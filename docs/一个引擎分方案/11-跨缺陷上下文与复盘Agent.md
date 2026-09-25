# 11 - 跨缺陷上下文与复盘 Agent

> 状态：设计中→实施
> 前置：S1-S9（一个引擎）、10-PIAgent对话日志
> 动机：缺陷隔离审计保证可复现与证据接地，但完全隔离也切断了三类有价值的上下文——
> 同文件其他缺陷的既有判定、本缺陷上一轮的判定、批次全局的模式视野。本方案以
> **有界注入 + 独立二阶视角**补齐，不引入无界共享会话（污染/不可复现/token 劣化）。

## 0. 设计立场

| 机制 | 为什么不用共享大会话 | 本方案替代 |
|---|---|---|
| 跨缺陷知识 | 污染漂移 + lost-in-middle | 判定摘要有界注入（§1）+ 判定层继承（S5 已有）+ 图工具按需扩展（S9 已有） |
| 跨轮记忆 | 旧结论锚定风险 | 上轮判定"仅供参考须独立复核"式注入（§2） |
| 全局视野 | 单会话装不下整个批次 | 独立复盘 Agent 二阶审视（§3） |

## 1. PR-A 同文件缺陷结论摘要（sibling verdict digest）

- 挂点：`HitDefectAuditOrchestrator` prompt 组装（FULL_ONCE/SEGMENTED 两处，接在链契约段后）
- 内容：同项目同文件、已有 AI 结论、排除自身的缺陷 ≤5 条，每条 ≤80 字：
  `【同文件既有判定（仅供参照，须独立复核）】\n- #87483 XXE（SynHostSystemThread.run）：需要人工复核`
- 实现：`CrossDefectContextPrompts.buildSiblingDigestSection(...)` 纯函数（可单测）；
  数据取 `vulnerabilityService.getVulnerabilitiesByProjectId`（内存过滤 file 相等）
- 开关：`ai.audit.sibling-verdict-digest-enabled` 默认 true（已登记 feature-flags.md）
- 失败语义：查询/拼装异常跳过该段，不影响审计（与链契约注入一致）

## 2. PR-B 重审上轮结论参考（prior verdict seed）

- 触发：当前缺陷存在非空 `aiAuditConclusion`（即重审场景）时注入
- 内容：`【上一轮审计判定（参考——请独立重新判定，不要默认沿用）】\n上轮结论：…\n摘要：…（≤200字）`
- 立场措辞刻意强调"独立重新判定"——记忆用于定向复核而非锚定
- 开关：`ai.audit.prior-verdict-seed-enabled` 默认 true（已登记）
- 说明：落在 prompt 层而非 AgentGraphRunner.seedMessages——runtime 无关（NATIVE 回退同样生效）；
  seedMessages 保留给后续完整会话桥

## 3. PR-C 跨缺陷复盘 Agent（batch debrief）

- 形态：**手动触发的二阶审视**——批次/项目审计完成后，独立 Agent 通读全部判定找系统性模式
- 输入：项目全部已审缺陷（≤50 条，按 id 倒序）：编号/类型/文件/结论/理由摘要（各≤100字）
- 输出契约（结构化 JSON，容错解析）：
  ```json
  { "summary": "…",
    "patterns": [ { "title": "同根因聚类", "severity": "high|medium|low",
                    "analysis": "…", "suggestion": "…", "affectedDefectIds": [87494, …] } ],
    "falsePositiveSuspects": [ { "defectId": 87483, "reason": "…" } ] }
  ```
- 执行：`NativeAgentRuntime.run(NativeAgentRequest.report(prompt, projectId))` 单轮；
  失败返回结构化错误（不静默）
- 留痕：`ai_audit_logs` 事件 `DEBRIEF_COMPLETED`（status=success/failed，detail 记缺陷数/模式数）
- 端点：`POST /api/ai-audit/projects/{projectId}/debrief`

## 4. PR-D 前端复盘入口

- AIAudit 页「分析漏洞」按钮组旁新增「跨缺陷复盘」按钮 + 居中 Modal（BlackboardModal 同款形态）：
  loading（LLM 单轮 ~20s）→ summary + 模式卡片（标题/严重度/分析/建议/影响缺陷）+
  疑似误报清单 + 原文折叠

## 5. 验收标准

1. 同文件有已审缺陷时 prompt 含摘要段（≤5 条、排除自身）；无则不注入；开关关闭零注入
2. 重审时 prompt 含上轮判定段并带"独立重新判定"指令；首审无此段
3. 复盘端点：无已审结论 → 明确错误；正常 → 返回 patterns 结构且 ai_audit_logs 留痕
4. 注入段拼装异常不影响审计主流程
5. 两开关登记 feature-flags.md（FeatureFlagsRegistryTest 通过）

## 6. 边界

- 不做：自动复盘挂批末（成本；先手动验证价值）、复盘结论反写判定（只读审视）
- 性能注记：sibling digest 每缺陷一次项目级查询（批内 N 次），项目缺陷量为几十级可接受；
  若上量改为批内缓存
