# TODO-222：硬编码凭证「秘密存在性」审计范式

> 2026-11-11。为 HARDCODED_CREDENTIALS（硬编码凭证，含别名 HARDCODED_SECRET/HARDCODED_PASSWORD）
> 建立独立审计范式，镜像已验证的控制存在性范式（TODO-212/TODO-217）全链路落地。

## 1. 背景与问题

缺陷审计页对硬编码类告警的 AI 审阅标准存在四个结构性问题：

1. **单向确认、无否定出口**：`VulnerabilityDecisionTrees` 的 WEAK_PASSWORD 段把「硬编码密钥/口令在源码中」
   列为确认条件（无需追调用方），但否定条件全是弱哈希向（bcrypt/常量时间比较）——
   测试夹具 / 占位演示值 / 公开标识（client_id、公钥）/ 运行时可覆盖默认值没有合法否定路径。
   CWE-798 要求值**被用作凭证**（入站认证/出站服务认证/加密内部数据），纯存在 ≠ 漏洞。
2. **范式路由缺口 → prompt 自相矛盾**：硬编码族不在 `AuditParadigmRouting` 控制范式名单，
   prompt 以污点三段论主导；而模板条件 A 明文「入口数据来自…硬编码 ⇒ 条件 A 不成立」——
   同一 prompt 内三段论说「不是漏洞」、决策树说「是漏洞」，结论随模型当轮理解摇摆。
3. **检测器误报控制参差**：Config/Go 检测器词表较好，Go worker 只有长度门槛无占位词表；
   确认偏置会放大噪声。另 `CallChainCodeExtractor` 存在一份未走单一事实源的内联判定副本
   （漏 INFORMATION_LEAK、用更宽的 SENSITIVE_DATA）。
4. **批量准入被拦**：制品检测器硬编码告警是单节点链，verdict=CANDIDATE（静态刻度 0.45）
   低于默认批量阈值 0.5，默认进不了批量 AI 审计（只能显式点名/降阈值）。

## 2. 方案总览：秘密存在性三问

判定对象从「污点流」换成「常量值本身」，三问与控制存在性三问同构：

| 问 | 名称 | 判定 | 否定出口 |
|---|---|---|---|
| 1 | `secret_realness` 值真实性 | 真实凭据形态（高熵、AKIA/PEM、长 hex/base64）→ 继续第 2 问 | 占位/演示值、测试夹具、公开标识（client_id/公钥）→ 不是漏洞 |
| 2 | `credential_usage` 凭证用途 | 被用作凭证（认证/出站/加密，CWE-798 口径）→ 继续第 3 问 | 普通常量/文案/资源名 → 不是漏洞 |
| 3 | `exposure_context` 生产暴露 | 生产可达且无外部配置覆盖 → **存在漏洞** | 测试/死代码路径 → 不是漏洞；覆盖不明 → 人工复核 |

- **存在漏洞 ⇔ 三问全过**；任一问有代码证据否定 ⇔ 不是漏洞；用途或覆盖不明 ⇔ 人工复核。
- 开源项目口径：发布默认口令（CWE-259，出厂即生效）仍是漏洞；开发便利值/测试值不是。
- `taint_source_ok / reaches_sink_ok / no_effective_sanitizer_ok` 填「未知」（与控制范式同款处理，
  绕开与严格 JSON 一致性约束的表面冲突）。

## 3. 落地清单（全部已实现）

### P0 判定标准

| 文件 | 改动 |
|---|---|
| `audit/ai/AuditParadigmRouting.java` | 新增 `isSecretParadigm`（子串匹配 HARDCODED_CREDENTIAL/SECRET/PASSWORD；与 isControlParadigm 互斥） |
| `audit/ai/AuditPromptBuilder.java` | 秘密范式切换段（三问 + CWE-259 口径 + exploitation 口径 + secretRealnessFacts 注入），夹在控制段与决策树之间 |
| `config/VulnerabilityDecisionTrees.java` | WEAK_PASSWORD 移除硬编码单向确认句；新增 HARDCODED_CREDENTIALS 段（三问三路对齐 + 六类否定出口 + 复核收敛）；头部口径改为「已切换范式的类型以范式段为准」 |
| `audit/ai/CallChainAuditContext.java` | 新增字段 `secretRealnessFacts` |
| `audit/ai/CallChainCodeExtractor.java` | 内联控制范式判定副本改走 `AuditParadigmRouting.isControlParadigm`（行为修复：补 INFORMATION_LEAK；单源防漂移） |

### P1 确定性事实注入（镜像 AuthzCoverageFactsService）

- **`audit/ai/SecretRealnessFacts.java`**（纯静态）：从命中行提取键名/值
  （properties 等号行 → yaml/结构体冒号行 → Go/Java 运算符赋值 → 行内引号字面量兜底），
  按四类机械事实渲染——路径形态（复用 `ScanSourceExemptionPolicy`：TEST_SOURCE/CODEGEN_TEMPLATE）、
  键名语义（公开标识词表 vs 秘密命名词表）、值形态（占位/可覆盖引用/布尔数字短值/CJK/路径形态/
  全大写标签/已知密钥形态/长度+香农熵）、综合三态 `PLACEHOLDER_OR_TEST / PUBLIC_OR_NON_SECRET /
  REAL_LOOKING / UNKNOWN`（负向优先）。渲染纪律「事实不裁决」：REAL_LOOKING 仍须完成第 2/3 问。
- **`audit/ai/SecretRealnessFactsService.java`**：`(projectId:fileUuid:file:line)` LRU 缓存，
  开制品读命中行（±行号容错解析），失败恒 null + warn 回落 LLM 自证。
- **编排器接线**：`auditOne` 尾部按 `isSecretParadigm && 服务在场` 注入（镜像 authzCoverageFacts 位）。

### P2a Agent 工具面

- `NativeAgentAuditContext.secretParadigm` 标记（编排器 runNativeAuditGraph 设置）。
- `ControlParadigmToolboxFactory.derive(...)` 双范式分支：控制范式 → `search_security_config +
  read_source_file`（不变）；秘密范式 → `read_source_file + grep_source`（常量用途追踪/配置覆盖核查）。
  scopedView 隔离纪律不变；旧重载委托保留（零破坏）。

### P2b 对抗复核

- `AdversarialRecheckPrompts.SECRET_SYSTEM_PROMPT`：反驳者五路径（值不真实/非秘密标识/用途不成立/
  部署可覆盖/误读证据），工具指令 grep_source/read_source_file；裁决 JSON 合约与既有一致
  （sustain|overturn|uncertain）。
- `AdversarialRecheckService.recheckMainTrackSecret(...)`：与 recheckMainTrack 共用会话公共路径
  （重构为 `recheckMainTrackCommon`），开关共用 `ai.audit.hit-defect.adversarial-recheck-enabled`。
- 编排器对抗门扩展：秘密范式 confirmed → secret 路径（透传 secretRealnessFacts）；
  overturn 只降级复核（ADVERSARIAL_OVERTURN）语义不变。

### 批量准入放行

- `HitDefectAuditOrchestrator.selectCandidates` 新增 `isSecretParadigmCandidate` 旁路：
  秘密范式 + 无 confidenceScore + 显式 CANDIDATE → 放行（等效门槛 0.45）。
  PROVEN/有分数走原逻辑；INCONCLUSIVE/SANITIZED/NOT_REACHABLE 仍拦。
- 边界不动：`AiAuditScopeFilter` webSourceMode=ONLY_WEB 仍拦 NOT_APPLICABLE（用户显式 Web-only 意图）。

## 4. 开关清单

| 键 | @Value 兜底 | 主配置 | docker profile | 说明 |
|---|---|---|---|---|
| `ai.audit.secret-presence.facts-injection-enabled` | false | **true** | `${AI_AUDIT_SECRET_FACTS_INJECTION_ENABLED:true}` | 秘密真实度事实注入（关=回落 LLM 自证） |
| `ai.audit.secret-paradigm-tools.enabled` | false | **true** | `${AI_AUDIT_SECRET_PARADIGM_TOOLS_ENABLED:true}` | 秘密范式工具面（关=回落基础工具箱） |
| `ai.audit.hit-defect.adversarial-recheck-enabled` | false | （沿用现状） | （沿用现状） | 主轨道对抗复核（控制+秘密范式共用） |

## 5. 验证

- 单测（backend 模块，JDK 8）：
  - 聚焦集 84 个全绿：`AuditParadigmRoutingTest`（含互斥/混合形态）、`AuditPromptBuilderParadigmTest`
    （范式段互斥 + 事实注入）、`VulnerabilityDecisionTreesTest`（拆分锚 + 否定出口）、
    `SecretRealnessFactsTest`（15 个语料用例）、`SecretPresenceConfigLockTest`（配置锁）、
    `AdversarialRecheckSecretPromptsTest`（反驳者合约 + 防串轴）、
    `HitDefectAuditOrchestratorCandidateTest`（放行/回归矩阵）。
  - 回归集 98 个全绿：CodeExtractor / ToolboxFactory / NativeAgentRuntime / 编排器全族 /
    patrol 域 / Prompt 升级策略。
  - 顺手修正存量断裂：`DataInitializerAuditPromptUpgradeTest` 断言 17 个字段 → 18 个
    （2026-11-10 v2 加 poc_http_request 后模板已 18，测试未跟）。
- 端到端（GeoServer 项目 projectId=71）：
  1. 点名一条硬编码漏洞发起 AI 审计 → SSE 面板 prompt 含「审计范式切换：秘密存在性」三问段与事实段；
     测试夹具命中可合法判「不是漏洞」并有否定理由。
  2. 不点名发起批量（默认阈值 0.5）→ 硬编码 CANDIDATE 告警进入审计队列。
  3. 确认一条判「存在漏洞」的硬编码触发对抗复核标记（需开 adversarial-recheck 开关）。

## 6. 边界与后续

- Go/PHP worker 侧占位词表本次不动——P1 事实注入在审计侧兜住所有生产者（含 worker 告警）。
- DB 自定义 `Audit_prompt` 模板：范式段在 `appendEvidenceContext` 追加（模板之后），无需升级 marker。
- 秘密范式类型清单当前为 HARDCODED_*；后续若新增「敏感值存在型」类型（如硬编码 IV），
  在 `AuditParadigmRouting.isSecretParadigm` 增补关键词即可，全链路自动生效。
