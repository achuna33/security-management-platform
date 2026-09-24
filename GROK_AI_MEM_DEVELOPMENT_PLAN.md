# AI_MEM 当前功能说明与后续开发方案

更新时间：2026-09-24
交接对象：Grok 及后续维护 AI_MEM 的开发者
项目目录：`security-management-platform-relay`
本文范围：平台内的 AI_MEM / AI 审计引擎，不是对本仓库做一次安全审计。

## 1. 先给结论

AI_MEM 已经具备一条可运行的“源码制品 → Pi Agent/LLM → 工具证据 → finding → Web 展示”链路，审计结果也已经有结构化输出、证据收据、覆盖摘要和多轮合并能力。

但是目前还不能宣称“漏洞已经挖全”。最主要的原因不是缺少提示词，而是以下能力仍不完整：

- 无 tools 的模型在大项目上的 ONE_SHOT 分页续跑尚未完成最终验收；
- Pi Agent 的上下文会随轮次持续增长；
- 入口、Sink、caller、分支的候选基线仍主要依赖模型主动发现，缺少确定性基线；
- 跨文件、跨分片调用链和动态分派/反射/插件/运行时配置还不能可靠闭合；
- 当前工作区存在大量未提交的其他开发改动，下面的“已完成”指代码能力已经落地或有定向验证，不代表这些改动已经合并、发布或通过全量测试。

因此，当前产品对外应把不能被真实收据和完整语义覆盖证明的结果显示为 `PARTIAL`，不能用 finding 数量代替覆盖率。

## 2. AI_MEM 在平台中的位置

运行链路如下：

```text
上传代码制品
  -> AiMemStaticAnalysisEngine
  -> AiMemLlmAuditor
  -> PiAgentAuditor / PiAgentLoop
  -> read / grep / find / audit_pass / submit_findings
  -> AiMemFindingParser / Persistence
  -> AnalysisRun / 漏洞表 / Web 任务页
```

运行时使用的是项目 classpath 里的资源，不是直接读取开发机全局的 `~/.codex/skills`：

```text
AICodeaudit/backend/src/main/resources/ai-audit-engine/skills/security-audit/SKILL.md
AICodeaudit/backend/src/main/resources/ai-audit-engine/skills/audit-playbook/SKILL.md
AICodeaudit/backend/src/main/resources/ai-audit-engine/playbook.md
AICodeaudit/backend/src/main/resources/ai-audit-engine/coverage-completeness.md
AICodeaudit/backend/src/main/resources/ai-audit-engine/engine-notes.md
```

主要实现类：

```text
AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/aimem/PiAgentLoop.java
AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/aimem/PiAgentTools.java
AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/aimem/AiMemLlmAuditor.java
AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/aimem/AiMemSourceInventory.java
AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/aimem/AuditSummaryValidator.java
AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/aimem/AiMemFindingParser.java
AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/aimem/AiMemFindingPersistenceService.java
AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/UnifiedFindingFingerprint.java
```

## 3. 已经开发完成的功能

下面这些能力已经在代码、契约或定向测试中落地。由于当前工作树还没有完成一次全量回归，接手时仍应重跑测试，但不需要从零设计这些功能。

### 3.1 结构化 finding 与 Web 输出契约

`submit_findings` 已有稳定 envelope，核心字段为：

```json
{
  "findings": [],
  "auditSummary": {
    "status": "COMPLETE|PARTIAL",
    "inventory": {},
    "coverage": {},
    "unresolved": [],
    "exclusions": [],
    "limitations": [],
    "reviewPasses": []
  }
}
```

每条 finding 要求包含标题、类型、等级、文件、行号、方法、描述、修复建议、规则、证明状态、置信度、证据和 HTTP 请求等字段。未知值使用 `0`、空字符串或空数组，不使用 `null`。

已经落地的约束包括：

- `AuditSummaryValidator` 校验 summary 结构和终态条件；
- JSON Schema、API 文档、fixture、运行时 tool schema 已同步；
- HTTP 请求只允许安全的 origin-form，不能由模型伪造“已验证”结果；
- 无法证明完整覆盖时自动降级为 `PARTIAL`；
- 非 HTTP 的 CLI、任务、MQ、RPC、文件和配置入口仍允许提交 finding，`httpRequests` 使用空数组并说明原因。

主要契约文件：

```text
AICodeaudit/contracts/ai-audit-v1/schema/skill-submit-findings-request.schema.json
AICodeaudit/contracts/ai-audit-v1/api.md
AICodeaudit/contracts/ai-audit-v1/fixtures/skill.submit-findings.request.json
```

### 3.2 八个独立审计 pass 与真实工具收据

平台已经有可执行的 `audit_pass`，不再只接受模型写一串 pass 名称。`find`、`grep`、`read` 成功时返回真实 `receiptId`，`audit_pass` 必须引用本轮真实收据。

稳定 pass ID 为：

```text
inventory
entrypoints-authz
injections-dataflow
files-boundaries
business-state
configuration-deployment
sinks-callers
independent-review
```

运行时会生成 `passLedger` 和兼容的 `reviewPasses`，记录收据、路径、操作计数和语义 scope。以下情况不能关闭为 `COMPLETE`：

- 缺少任一 pass；
- receipt 不是本次实例产生的真实收据；
- 路径不在无过滤 `find /target` 清单中；
- 只有 grep 命中而没有完整 `read`；
- 语义 scope 缺少所要求的入口、分支、Sink 或 caller 维度。

### 3.3 文件、行号和证据覆盖关联

`semanticCoverage` 已接入运行时。它会把 finding、evidence step 和 `audit_pass.scope` 中的路径/行号关联到真实 `read` 范围，并检查：

- 文件是否出现在完整的 `find` 清单；
- 行号是否在完整 `read` 行范围；
- 是否只是 grep 命中而没有读取正文；
- scope 行是否有完整的语义维度声明。

覆盖状态为 `OPEN` 或存在 unresolved debt 时，结果会自动变成 `PARTIAL`。这能阻止模型从截断的搜索摘要直接提交“已闭合”的漏洞，但它仍不能证明业务语义本身没有漏项。

### 3.4 工具分页和源码读取边界

以下工程性漏报问题已有处理：

- `find/grep` 按消息上限动态分页，游标推进到实际返回位置，避免消息层裁剪造成跳过；
- `read` 支持行范围、长单行和空文件；
- 极长归档路径会返回 `rowTruncated`、推进 offset 并保留覆盖债务；
- 搜索/读取遇到未解析、截断或未知路径时会留下明确 unresolved；
- 工具型 Agent 的中间 `PARTIAL` 会作为 checkpoint 继续，而不是在第一条 finding 后结束。

### 3.5 finding 身份与去重

`UnifiedFindingFingerprint` 已升级到 `unified-finding/v2`，并被持久化、Agent checkpoint 和 ONE_SHOT fallback 共用。指纹会综合：

- `ruleCode`、`type` 和效果类别；
- 文件、稳定 Sink 行、方法/签名；
- evidence 的 `logicalId`、变量、角色和 Sink 描述；
- 必要时使用稳定的规则/描述摘要。

因此，同一位置的 SQL 注入和命令注入、不同变量或不同 Sink 不会被错误压成一条；同一漏洞只因措辞轻微变化或行号小幅变化时仍可去重。

### 3.6 多模型协议和 tool-call 兼容

以下适配已经落地或有定向回归：

- OpenAI-compatible tool calls；
- Anthropic Messages 的 `input_schema`、`tool_use`、`tool_result` 和 SSE 解析；
- DashScope 原生 tools、多个 choice、嵌套/直接 tool-call shape 和 finish reason；
- 同批多个/并行 tool call、连续 tool result、重复 JSON 和空文本；
- `submit_findings` 不会让同批尚未执行的 `read/grep` 被提前丢弃。

### 3.7 Pi Agent checkpoint、执行事件和降级保留

已有以下行为：

- Agent 没有提交最终结果时，会保留已经获得的 checkpoint findings；
- tools 不可用时显式记录 `AI_MEM_AGENT_TOOLS_UNSUPPORTED`，进入有界 ONE_SHOT 兼容路径；
- 模型调用、tool 调用、结果和失败原因可写入执行事件；
- 取消、超时、异常结束不会伪装成成功审计。

### 3.8 归档边界和前端展示

已加入 WAR/JAR 归档覆盖测试及基础边界处理：外层容器、静态资源和嵌套一方源码有不同的 inclusion/exclusion 语义；损坏归档、深度超限和读取上限会留下 `archive-*` debt 并降级 `PARTIAL`。

前端任务页已经能够展示或读取：

- 审计状态和降级原因；
- 文件、入口、分支、Sink、caller 计数；
- pass 完成数和 `passLedger`；
- `semanticCoverage` 证据定位进度；
- unresolved、limitations 和 ONE_SHOT `shardProgress`。

对应页面：`AICodeaudit/frontend/src/pages/AuditTasks.tsx`。

## 4. 已写代码但不能视为“最终完成”的部分

### 4.1 ONE_SHOT 分页续跑（当前最高优先级）

当前 `AiMemSourceInventory` / `AiMemLlmAuditor` 已开始支持：

- `SourceShardPage`；
- `startOffset`、`nextOffset`、`totalCandidates`、`hasMore`；
- `inventoryFingerprint`，用于制品内容变化时使旧游标失效；
- 持久化已完成 findings 和 summary；
- `COMPLETED(PARTIAL)` 场景下保留可续跑 checkpoint；
- Web/API 隐藏私有 checkpoint 字段。

但这部分是本轮临近交接时才修改的，新增“超过一页后下一次继续”的测试运行曾被中断，当前不能宣称已通过。现有 reference 文档仍有 `shardProgress.version=1` 的描述，而代码已经出现 v2 字段，契约同步也未最终验收。

### 4.2 当前验证状态

历史定向运行中曾出现以下通过记录（接手时必须重新执行，不能只相信旧报告）：

- `AnalysisRunServiceTest`：4 项；
- `AiMemSourceInventoryTest`：5 项；
- 旧版 `AiMemLlmAuditorShardTest`：3 项；
- `PiAgentLoopTest`：23 项；
- `PiAgentPassLedgerTest`：9 项；
- `AiAuditV1ContractConformanceTest`：2 项；
- `PiAgentArchiveCoverageTest`：4 项。

当前状态的限制：

- 最新 shard 测试包含第 4 个“跨配置页续跑”场景，但最后一次 Maven 运行被中断，报告为空；
- backend 全量测试尚未重跑；
- 最新前端字段变更尚未重新执行前端构建；
- 工作区大量文件未提交，不能用 `git diff` 直接推断所有改动都属于 AI_MEM。

## 5. 尚未开发或必须补齐的工作

### P0-A：收口 ONE_SHOT 分页续跑

建议先 review 当前实现，再决定保留、重写还是拆成独立提交。必须验证：

1. 0 个候选、恰好一页、超过一页、最后一页不足 `maxFiles`；
2. 服务重启后能从同一 `analysisRunId` 恢复；
3. 制品内容变化后旧游标和旧 findings 不会错误复用；
4. 产品重试入口确实复用 checkpoint，而不是重新创建空 run；
5. 终态写入不会覆盖私有 `checkpointFindings`；
6. API/Web 不泄露私有 checkpoint；
7. 所有文档、schema、fixture、前端类型和代码统一 `shardProgress` 版本。

验收例：`maxFiles=2`、5 个候选文件、连续三次运行，最终处理 5 个文件，模型调用总数为 5，不能重复或跳过。

### P0-B：控制 Pi Agent 上下文增长

当前多轮循环会不断累积 assistant/tool 输出。48 轮、每轮约 12KB 时，上下文可能达到数百 KB，后半程会出现超上下文或遗忘早期入口的问题。

建议实现：

- 明确字符/token 预算；
- 永久保留 system、skill 摘要、覆盖 ledger、checkpoint findings；
- 只保留最近若干轮原文；
- 把旧的 read/grep 输出压缩成结构化证据索引；
- 压缩时写入运行事件；
- 无法无损保留时保持 `PARTIAL` 并提供续跑点。

### P0-C：建立确定性入口、Sink、caller 和分支基线

现有 `audit_pass.scope` 主要验证模型提交的路径和行号，不能证明模型没有把入口数或 Sink 数报成 0。需要使用 regex、AST、已有 SAST/CPG 或规则引擎生成候选基线，至少覆盖：

- HTTP/RPC/gRPC/WebSocket、MQ、定时任务、CLI、插件和子进程入口；
- SQL/ORM、命令、模板/表达式、文件/归档、URL/SSRF、反序列化、XSS 等 Sink；
- 认证、租户/对象范围、异常/重试/异步和配置覆盖分支。

候选非空时，禁止提交空 scope。每个候选必须处于 `reviewed`、`finding`、`excluded` 或 `unresolved` 之一；动态分派、反射和插件目标无法解析时必须是 `PARTIAL`。

### P1-A：工具型 Pi Agent 的持久化续跑

ONE_SHOT 之外，工具型 Agent 在轮次耗尽时通常只得到 `COMPLETED(PARTIAL)`。需要持久化：

- 文件、入口、类别、Sink 和 caller 工作队列；
- 按入口或漏洞类别拆分的 run shard；
- 下一次运行恢复未完成队列；
- 使用 v2 fingerprint 合并 finding；
- 所有 shard 完成后再做全局 caller/Sink 复核。

### P1-B：跨分片全局核对

每个 ONE_SHOT 分片独立调用模型，无法可靠闭合跨文件调用链。增加最终 reconciliation：

1. 汇总全局入口索引；
2. 汇总 Sink 和 caller 索引；
3. 将跨片 source→sink 候选重新送入模型；
4. 独立复核同一入口的兄弟分支和不同 Sink；
5. 没有 tools provider 时，即便文件已遍历完，整体仍保持 `PARTIAL`，除非有确定性的全局分析证据。

### P1-C：补齐源码候选类型和漏洞类别矩阵

当前 inventory 仍可能漏掉无扩展名脚本、shebang 文件、`.htaccess`、`.npmrc`、`Procfile`、模板、启动脚本、部署配置和一方插件清单。应增加内容探测和特殊文件名规则，并明确 vendor/first-party 边界。

审计类别至少要分别统计 candidate/reviewed/finding/excluded/unresolved：

```text
认证、授权、IDOR、租户隔离
SQL/ORM、命令、模板/表达式、LDAP/NoSQL、XSS
路径、文件、上传、解压、归档
SSRF/URL、反序列化、类加载
业务状态、竞态、重放、幂等、配额
配置、部署、密钥、调试接口、日志泄露
MQ/job/RPC/CLI/插件/子进程边界
```

### P2-A：归档、依赖和插件边界

继续补充：超大未知大小压缩 entry、深度和成员数上限、嵌套一方源码可读性、first-party plugin 不被当成 vendor 排除、外层容器不被误计为已审计源码。

### P2-B：建立固定漏报基准和端到端指标

建议建立稳定 fixture：

- 同一入口连接两个不同 Sink；
- 同一行同时存在 SQL 和命令注入；
- 不同参数进入同类 Sink；
- 第 321 个以后文件中存在漏洞；
- 跨分片 controller→service→sink；
- 动态路由、反射和配置覆盖；
- 不支持 tools 的 provider。

至少统计：

- 文件召回率；
- 入口召回率；
- Sink 召回率；
- finding 召回率；
- 重复率；
- `PARTIAL` 诚实率；
- 每次运行的 token、轮次、模型调用和续跑次数。

## 6. 推荐开发顺序和交付物

### 阶段一：先恢复可验证基线

1. 保存当前工作树状态，按 AI_MEM 相关文件逐一 review；
2. 使用 JDK 8（项目会拒绝 JDK 21）；
3. 先运行 `AiMemLlmAuditorShardTest`、`AiMemSourceInventoryTest`、`AnalysisRunServiceTest`、`PiAgentPassLedgerTest`、`AiAuditV1ContractConformanceTest`；
4. 修正 v1/v2 文档、schema、fixture 和前端类型不一致；
5. 再跑 backend 全量测试和前端构建。

交付物：一份可复现测试报告、一份 `shardProgress` 契约、一组独立提交。

### 阶段二：完成 ONE_SHOT 可靠续跑

完成 P0-A 的边界和重启测试，确认数据库 checkpoint、终态 summary、API 投影和 Web 展示的隐私边界。

交付物：可恢复的分页游标、内容指纹失效策略、5 文件三次续跑验收 fixture。

### 阶段三：控制 Agent 上下文并补确定性基线

先实现上下文预算/压缩，再接入入口/Sink/分支候选基线。不要继续只堆 prompt；必须让 runtime validator 能阻止虚假的 `COMPLETE`。

交付物：上下文压缩事件、候选 ledger、动态目标 unresolved 规则和覆盖指标。

### 阶段四：全局闭环和漏报基准

实现工具型 Agent 续跑、跨分片 reconciliation、类别矩阵和固定 fixture，最后才调整默认预算或模型提示词。

交付物：召回率/重复率/成本报告，以及明确的 `COMPLETE` / `PARTIAL` 产品展示规则。

## 7. 接手时的安全操作约束

- 不要执行 `git reset --hard`、`git checkout -- .` 或覆盖整个工作树；当前有大量用户未提交改动。
- 不要把全局 `~/.codex/skills/ctf-audit-memory` 当成运行时 Skill 的唯一来源；平台 classpath 资源必须同步。
- 不要把“八个 pass 收据齐全”解读成完整业务覆盖；动态分派、跨分片调用链和语义候选仍需独立证明。
- 不要把 `findings=[]` 解读成没有漏洞；只要有未读取、截断、未知动态目标或未完成 pass，就必须是 `PARTIAL`。
- 不要在本阶段直接提交、推送或部署；先完成 review、定向测试和契约同步。

## 8. 与旧文档的关系

仓库中的 `GROK_HANDOFF_AUDIT_SKILL.md` 仍可用于查阅历史改动和文件索引，但其中一部分测试数字和 ONE_SHOT 状态已过时。本文是本次交接的当前状态和开发顺序参考；如两份文档冲突，以当前代码、最新测试日志和本文件第 4 节的“待验收”说明为准。
