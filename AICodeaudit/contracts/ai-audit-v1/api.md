# ai-audit-v1 — 智能审计服务对外契约（微服务改造 M2 第一步，契约先行）

> 状态：**已固化**（2026-09-08 依据现有 Java 实现逆向落 schema + golden fixtures；Go 版实现按此对拍，字段漂移在 CI 拦截）
> 来源：总体设计方案 §7 M2「ai 域 REST/SSE/事件契约固化(contracts/ai-audit-v1)，Java 实现先对拍通过」
> 原则：**前端与 Dify 零改动**——路径、SSE 事件格式、回调机制与现状完全一致。
> 对拍测试：`backend/src/test/java/com/codeaudit/code_audit_backend/contract/AiAuditV1ContractConformanceTest.java`

## 1. REST/SSE API 面（现有实现：`/api/ai-audit/**`）

| 方法 | 路径 | 类型 | 说明 | schema |
|---|---|---|---|---|
| GET | `/api/ai-audit/hit-defects` | SSE | 批量审计进度流（事件名/字段见 §2） | sse-hit-defects-* |
| POST | `/api/ai-audit/hit-defects/jobs` | JSON | 创建异步审计任务 → jobId。可选 `attachIfActive=true`：项目已有进行中批次时不新建，返回该批次并置 `attached=true`（AI 审计工作台「发起批量审计」使用；不带该参数总是新建） | rest-hit-defects-job-create-response |
| GET | `/api/ai-audit/hit-defects/jobs/{id}` | JSON | 任务状态查询（13 字段快照） | rest-hit-defects-job-status |
| POST | `/api/ai-audit/hit-defects/jobs/{id}/cancel` | JSON | 取消任务（受理语义，终态以查询为准） | rest-hit-defects-job-cancel-response |
| GET | `/api/ai-audit/workflow/readiness` | JSON | 自建 Agent 就绪检查（hasApiKey/hasAuditModel/dslFlavor） | rest-workflow-readiness |
| POST | `/api/ai-audit/workflow/ensure` | JSON | 确保 Agent 模型配置就绪（readiness + success/created） | rest-workflow-ensure-response |
| GET | `/api/ai-audit/stream-chat` | SSE | 会话式审计聊天（流式） | sse-stream-chat-* |
| GET | `/api/ai-audit/chat` | SSE | 会话消息（流式，另有 heartbeat 帧） | sse-stream-chat-* |
| POST | `/api/ai-audit/test-agent` | JSON | 自建 Agent 连通性测试（历史别名已删除，无 frozen schema） | — |
| GET | `/api/ai-audit/chat-queue` | JSON（数组根） | 会话待发消息队列 | rest-chat-queue-response |
| POST | `/api/ai-audit/chat-queue/clear` | JSON | 清空会话待发队列（`{status:"cleared"}`） | rest-chat-queue-clear-response |
| GET | `/api/ai-audit/chat/history` | JSON | 会话历史（conversationId/scene/messages，无会话时 conversationId=null） | rest-chat-history-response |
| DELETE | `/api/ai-audit/chat/history` | JSON | 清空会话历史（`{status:"ok", scene}`） | rest-chat-history-clear-response |
| GET | `/api/ai-audit/defects/{defectId}/paths` | JSON | 缺陷多路径审计列表（defectId/projectId/pathCount/paths） | rest-defects-paths-response |

鉴权：JWT。按需补码已改为自建 Agent 进程内 `supplement_methods` 工具调用，不再有 HTTP 补码端点（历史 HTTP 补码口已删除，P4/TODO-157）。

## 1.1 AI 技能引擎 finding 提交契约

AI 技能引擎的 `submit_findings` 是内部工具调用，不新增 HTTP 路由；它使用
`fixtures/skill.submit-findings.request.json` 和
`schema/skill-submit-findings-request.schema.json` 定义的唯一 JSON envelope：

```json
{"findings": [], "auditSummary": {"status": "PARTIAL", "inventory": {"filesDiscovered": 0, "filesReviewed": 0, "filesPartial": 0, "filesSkipped": 0, "filesUnread": 0, "artifactsDiscovered": 0, "services": 0}, "coverage": {"entriesDiscovered": 0, "entriesReviewed": 0, "callablesReviewed": 0, "branchesDiscovered": 0, "branchesReviewed": 0, "sinksDiscovered": 0, "sinksReviewed": 0, "callersReconciled": 0}, "unresolved": [], "exclusions": [], "limitations": [], "reviewPasses": []}}
```

`findings` 为空表示本轮没有可提交的发现。每条 finding 必须携带能够直接
驱动 Web 列表、详情和证据页的字段：`title`、`type`、`severity`、`file`、
`line`、`methodName`、`description`、`recommendation`、`ruleCode`、
`proofStatus`、`confidence`、`evidence` 和 `httpRequests`。未知值使用
`0`、空字符串或空数组，不使用 `null`；`confidence` 范围为 0 到 1。

`proofStatus` 与 `confidence` 分开表达证据结论和可信度，不能用置信度替代
端到端证明。`evidence` 可以是文本或结构化步骤；`chains`、`entryReach`、
`scoreBreakdown`、`rulePattern` 和 `degradationReason` 是可选的结构化增强
字段。存在真实 HTTP 入口时，`httpRequests` 至少包含一个带完整 origin-form
`raw` 请求行（`/path` 或 `*`）和 `Host: target.invalid` 的包；`verified` 只能
省略或为 `false`，不能由模型自报验证。没有入口时必须传空数组并说明缺失原因。
请求包只是未验证复现材料，模型不得把模板标记为已验证，也不得自行生成
项目 ID、漏洞编号、数据库 ID 或时间戳。平台在入库和返回 API 前会统一脱敏
认证头、Cookie、令牌、查询密钥和敏感请求体字段。

`auditSummary` 是覆盖完整性摘要，必须记录文件/制品、入口、callable、分支、
Sink 和 caller 的发现/复核计数，以及 `unresolved`、`exclusions`、
`limitations`、`reviewPasses`。运行时会额外写入 `passLedger`，每个 pass 行包含
`passId`、`status`、真实工具 `receiptIds`、覆盖路径、操作数和证据说明，并写入
`semanticCoverage`（finding/evidence 定位与实际 `read` 范围的关联计数和未闭合项）；
这些字段由 `audit_pass`/`read` 收据生成，不能仅由模型填写，grep 命中不能替代 read。
入口、分支、Sink 和 caller pass 还必须在 `audit_pass.scope` 中声明对应
`dimensions` 并提交 read-backed 行；空数组表示完成复核后没有该类单元，省略维度表示
未完成。运行时会把缺少维度或计数/行数不一致写入 `semanticCoverage.unresolved`。
无工具调用能力的中转站会按稳定文件顺序执行有界源码分片；运行时额外写入
`shardProgress` version 2（`mode=ONE_SHOT`、`completed`/`total`、`nextShard`、
`nextOffset`、`totalCandidates`、`hasMore`、`inventoryFingerprint`、失败片和
`resumable`）。该游标与制品 SHA、清单指纹和已发送摘录绑定并持久化到
`analysis_runs`。重试同一 `analysisRunId` 时从 `nextOffset` 继续，并复用私有
`checkpointFindings`；制品内容或指纹变化后旧游标和旧 findings 失效。API/Web
投影必须去掉 `checkpointFindings` 和嵌套 `summary`。分片全部遍历也不代表跨分片
调用链已闭合，因此整体仍必须是 `PARTIAL`，直到工具型 Agent 完成反向 caller/Sink 复核。
只有 `status=COMPLETE`、八个 pass 均有 COMPLETE 收据、semanticCoverage 为 CLOSED
且没有未读/部分文件和未解决项时，前端才允许显示“完整覆盖”；
`submit_findings` v1 的新提交必须
携带该字段。旧生产者省略该字段时仅由服务端兼容层按 `PARTIAL` 接收，不能把
空 findings 当作零漏洞证明。

## 2. SSE 事件约定（按实际 wire 格式固化）

> 修订说明：骨架版 §2 曾以 answer/thinking/progress/done/error 五个语义类别描述；
> 逆向现有实现后按**真实事件名**固化如下（前端零改动的前提决定了契约必须描述 wire 事实）。
> stream-chat/chat 的事件名为 `message`/`complete`/`error`/`heartbeat`；
> hit-defects 批量审计的事件名为下表全集。

### 2.1 stream-chat / chat（会话式）

| event | 载荷要点 | schema / fixture |
|---|---|---|
| `message` | 增量帧 `{event, thinking, answer, message}`（event=Dify eventType；answer 已过滤工作流控制事件）；模型/工作流错误时同事件名发错误帧 `{event:"error", error, answer, message, fullAnswer}`，文案人性化、不绑定单一供应商；`skill_hit`/`skill_ingest` 亦走本事件名（TODO-106/113，后续补登） | sse-stream-chat-message ×3 fixtures（answer/thinking/error） |
| `tool` | chat Agent 工具循环工具帧（TODO-116，`ai.audit.chat-agent-loop` 开启时才推）：`{event:"tool", seq, turn, tool, args?, status:"running"\|"done"\|"error", durationMs?, error?, conversation_id?, session_id?}`。args 为脱敏预览（剔除服务端注入键 projectId/context/parsed，截断 300 字符）；同 seq 先 running 后 done/error，前端按 seq upsert | （待补 fixture） |
| `complete` | 终态帧 `{status:"complete"}`（正常与错误路径都会发送）；Agent 循环路径追加 `{cancelled?:true, agent_loop?:true, tool_calls?:N, message_id?}`（cancelled=用户「停止」中断） | sse-stream-chat-complete |
| `heartbeat` | 保活帧 `{event:"heartbeat", scope:"chat", ts}`（仅 chat 端点，15s 周期） | sse-stream-chat-heartbeat |

配套 REST：`POST /api/ai-audit/chat/cancel?requestId=&sessionId=`（TODO-116）——置位取消标志，
循环在下一轮次边界中断（ChatAgentCancelledException 收口：落库已有部分内容 + complete(cancelled=true)）。
历史回放：`GET /chat/history` 行新增 `toolTrace`（contextMetadataJson.toolTrace，数组；旧消息无此字段）。

### 2.2 hit-defects（批量审计进度流）

| event | 载荷要点 | schema / fixture |
|---|---|---|
| `start` | `{message, sessionId, scene}` | sse-hit-defects-start |
| `stats` | `{total, byType, defectTotal?, pathTotal?}`（可能发两次） | sse-hit-defects-stats |
| `processing` | `{current, total, defectId, phase, pathId?, pathIndex?, pathCount?, pathKeyHash?}` | sse-hit-defects-processing |
| `message` | LLM 流式增量 `{event, activeDefectId, thinking, answer}`（event=Dify eventType 或 thinking_start/message_complete） | sse-hit-defects-message |
| `prompt` | `{defectId, activeDefectId, prompt}`（>80k 字符截断展示） | sse-hit-defects-prompt |
| `ai_audit_saved` / `ai_audit_path_saved` | 单条结论落库 `{defectId, status, isVulnerable, aiAuditConclusion, aiAuditResult, defect?, modelSnapshot, ...}`——**对拍口径结构化字段** | sse-hit-defects-audit-result |
| `skipped` | `{defectId, status, code/reasonCode, reason/message, modelSnapshot}` | sse-hit-defects-audit-result |
| `failed` | skipped 字段 + `{success:false, errorCode, retryable, requestId}`（§7.8 终止事件契约） | sse-hit-defects-audit-result |
| `audit_done` | 批次终态汇总 `{defects, sessionId, total, processed, skippedCount, failedCount, chainNodesProcessed, status, reason?}`，发送后 SSE 关闭；`reason` 仅 `status=failed` 的非异常收尾携带（未完成原因——本帧之后发出的 `error` 事件到不了已关闭的流） | sse-hit-defects-audit-done |
| `error` | `{error}` 致命错误帧，发送后 SSE 关闭 | sse-hit-defects-error |

SSE fixture 包装约定：`{"sseEvent": "<事件名>", "data": {…真实载荷…}}`（SSE 帧 = 事件名 + data 两段，包装使两者都可对拍）。

错误文案与供应商解耦约定沿用 TODO-009（51e557e）。

## 3. 事件契约（消费/生产，见 ../events/）

- 消费：`evt.candidates.ready`（taskId/candidateIds/confidenceScores/aiAuditEligible）
- 生产：`evt.audit.completed`（findingId/isVulnerable/verdict/auditRef/confidence）

## 4. 编排灰度开关

`ai.audit.orchestrator = JAVA | GO`（按项目，默认 JAVA；与既有 DIFY|SKILL 模式正交）。
切换只影响编排进程归属，本契约面不变。

## 5. 固化清单（2026-09-08 完成）

- [x] hit-defects job 状态对象 schema（jobs/{id} 响应，13 字段 + JobStatus 五值枚举）
- [x] readiness 响应 schema（含项目不存在/未配置/可 ensure 三分支字段）
- [x] 按需补码走自建 Agent 进程内 `supplement_methods` 工具；历史 HTTP 补码请求/响应契约已下线删除（P4/TODO-157）
- [x] SSE 事件 fixtures（answer/thinking/progress/done/error 语义类别全部落为真实事件名 golden，共 13 条）
- [x] 对拍测试 `AiAuditV1ContractConformanceTest`（fixture↔schema 双向配对 + required/const/enum 校验，负向探针验证可拦截漂移）

## 6. 待补（Go 实现前）

- [x] `prompt` 帧与 `heartbeat` 帧独立 schema/fixtures（2026-09-08 固化：sse-hit-defects-prompt / sse-stream-chat-heartbeat，来源 SseHitDefectAuditProgressReporter#onPromptSent 与 AIAuditController#startHeartbeat）
- [x] `chat-queue`/`chat-queue/clear`/`chat/history`(GET/DELETE)/`defects/{id}/paths` 辅助端点 schema（2026-09-08 固化，5 schema + 5 fixtures；对拍测试新增数组根逐元素校验，负向探针可拦截）
- [ ] Go 实现侧对拍测试（消费同一 fixtures，跨语言 zero-drift）

## 7. 入口巡检：采信 / 驳回（2026-12）

> 设计稿 §9.4「处置动作矩阵」里的「采纳 AI 建议 / 不认同 AI」在入口巡检论证卡上的落点；前端 `ControlArgumentCard` 的「采信 Agent 论证 / 驳回」按钮此前没有后端落点。只追加本节，既有章节不变；未配 fixture/schema（本目录的对拍测试按显式映射校验，不登记即不参与）。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/ai-audit/entry-patrol/results/{resultId}/adopt` | 采信该条巡检结果的 Agent 论证：处置为**已确认** |
| POST | `/api/ai-audit/entry-patrol/results/{resultId}/reject` | 驳回该条巡检结果的 Agent 论证：处置为**误报**；请求体 `{ "reason": "…" }` 必填（≤500 字） |

**处置链路**：巡检结果行（`entry_patrol_results`）→ 其关联的快照行（`vulnerability_id`；一审 review 行经深审新建的漏洞取 `deep_vulnerability_id`）→ 快照行的 `finding_id`。

- 有关联台账：走台账处置（`PATCH /api/projects/{projectId}/findings/{findingId}/status` 同一实现），操作人取当前登录用户，备注为「入口巡检：采信 Agent 论证」或「入口巡检：驳回，原因：<reason>」——台账流水（`status_change`）自然留痕，快照行同步与漏洞运营同步照常。
- 只有快照行（未关联台账，或台账行已不存在）：直接更新快照行状态，**没有流水**。

**响应 `200`**（两端点同形）：

```json
{ "findingId": 123, "snapshotId": 456, "status": "confirmed" }
```

`findingId` 为 `null` 表示这一行只有快照、没有台账；`status` 是台账最终落定的状态（`confirmed` / `false_positive`）。

**状态码**

| 状态 | 触发 | 响应体 |
|---|---|---|
| 400 | 驳回原因缺失 / 超过 500 字（`REASON_REQUIRED` / `REASON_TOO_LONG`） | 统一错误体 `{success, errorCode, message, …}` |
| 403 | 无 `ROLE_SUPER_ADMIN` 且无 `perm:vulnerability:update_status` | 统一错误体 |
| 404 | 巡检结果不存在（`RESULT_NOT_FOUND`）；台账拒绝且其状态为 404 | 统一错误体 |
| 409 | 结论不是 confirmed / review（`VERDICT_NOT_TRIAGEABLE`，rejected = 入口安全、skipped、failed 都不可处置）；没有关联快照行（`NO_LINKED_SNAPSHOT`）；关联的快照行已不存在（`SNAPSHOT_NOT_FOUND`） | `{ "code": "<原因码>", "message": "<原因>" }` |

**权限**：`@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:vulnerability:update_status')")`，与台账处置写端点同一权限键。**待合并到 `findingAuthz` 开关**（`@findingAuthz.canUpdate()` + `finding.server-authorization-enabled`，见 `../finding-registry-v1/api.md` §3.3）：合并后这两个端点跟随开关，关闭开关时回到只要求登录。

## 8. 项目知识：只读列表与手动蒸馏（2026-12）

> 项目知识自动沉淀整改（`docs/项目知识自动沉淀整改方案-2026-12-13.md` §5）。只追加本节，既有章节不变；未配 fixture/schema（同 §7）。
> `GET /knowledge` 是既有端点的**增量扩展**：`available`、`total` 与 `items[]` 的原有字段（`id`、`kind`、`title`、`content`、`origin`、`status`、`updatedAt`）不变。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/ai-audit/knowledge?projectId=` | 项目知识只读列表（全状态）+ 蒸馏状态：开关、是否运行中、上次蒸馏摘要 |
| POST | `/api/ai-audit/knowledge/distill?projectId=` | 手动触发一次蒸馏。异步，**受理语义**：`accepted=true` 只表示已入队，结果以 `GET /knowledge` 的 `running` / `lastRun` 为准 |

### 8.1 GET /knowledge

```json
{
  "available": true,
  "total": 1,
  "items": [
    {
      "id": 1, "kind": "ARCH_FACT", "title": "…", "content": "…",
      "origin": "AGENT_DISTILL", "status": "ACTIVE", "updatedAt": "2026-12-13T10:20:31",
      "evidence": [{"file": "com/acme/config/WebMvcConfig.java", "line": 32, "quote": "addInterceptors"}],
      "sourceFile": "src/main/java/com/acme/config/WebMvcConfig.java"
    }
  ],
  "distillEnabled": true,
  "injectEnabled": true,
  "running": false,
  "lastRun": {
    "at": "2026-12-13T10:20:31", "eventType": "KNOWLEDGE_DISTILL_COMPLETED", "status": "success",
    "outcome": "ALL_FILTERED", "model": "glm-4.5", "operator": "alice", "durationMs": 208412,
    "factCount": 10, "accepted": 0, "filtered": 10,
    "reasons": {"FILTER_EVIDENCE_CLASS_NOT_FOUND": 9, "FILTER_EVIDENCE_UNRESOLVED": 1},
    "items": [{"title": "…", "kind": "ARCH_FACT", "disposition": "FILTER_EVIDENCE_CLASS_NOT_FOUND", "detail": "证据 0/1 可定位"}]
  },
  "lastRunAvailable": true
}
```

**`items[]` 新增字段**

| 字段 | 说明 |
|---|---|
| `evidence[]` | 证据引用，模型原样输出。`file` 为类全限定名或源文件路径；`line` 为清单给出的行号，清单未给出时为 `0`；`quote` 是模型从语料清单里摘的文字，**不是源码引文**。存量数据不是合法 JSON 时为 `[]` |
| `sourceFile` | 证据解析器在制品内定位到的条目（`fileHash` 的锚）：顶层条目为相对路径；内嵌归档里的类为 `<归档相对路径>!<条目路径>`。项目级汇总行与无证据的旧行为 `null` |

`status`：`ACTIVE` 会作为背景注入控制范式缺陷的审计提示词；`STALE` 为已失效，不再注入，仅展示。
`kind`：`AUTHZ_CONTROL` / `ARCH_FACT` / `PATTERN_OBSERVATION`；`origin`：`DETERMINISTIC` / `AGENT_DISTILL` / `HUMAN`。

**状态字段**

| 字段 | 说明 |
|---|---|
| `distillEnabled` | 蒸馏服务未装配或 `ai.audit.knowledge-distill.enabled=false` 时为 `false` |
| `injectEnabled` | 对应 `ai.audit.knowledge.inject-enabled`；知识服务未装配时恒为 `true` |
| `running` | 该项目有蒸馏在执行或排队 |
| `lastRun` | 该项目最近一条 `KNOWLEDGE_DISTILL_COMPLETED` / `KNOWLEDGE_DISTILL_SKIPPED` 事件的摘要；没有记录时为 `null`。**蒸馏服务未装配时不下发该键** |
| `lastRunAvailable` | `lastRun` 非空时为 `true`；未装配蒸馏服务时不下发 |

`lastRun` 的事件级字段：`at`、`eventType`、`status`（`success` / `failed` / `skipped`）、`errorCode`、`errorMessage`、`model`、`operator`、`durationMs`。
明细字段仅在事件里存在时下发：`outcome`、`reason`、`note`、`jsonPresent`、`factCount`、`accepted`、`filtered`、`reasons`、`items[]`、`corpusSignature`、`trackARows`、`trackBRows`、`tokensIn`、`tokensOut`（`rawAnswerHead` 不经本接口下发）。

**取值**

| 字段 | 取值 |
|---|---|
| `outcome` | `ACCEPTED`（有事实入库）/ `NO_FACTS`（模型未提取出事实）/ `ALL_FILTERED`（提取出的事实全部未通过校验）/ `UNPARSEABLE`（回答无法解析，事件记 `failed`）/ `FAILED` |
| `reason`（仅 `KNOWLEDGE_DISTILL_SKIPPED`） | `RUNNING` / `NO_NEW_CORPUS` / `DISABLED` / `SHUTDOWN` / `QUEUE_FULL` |
| `items[].disposition` | `ACCEPTED` / `FILTER_NO_EVIDENCE` / `FILTER_EVIDENCE_UNRESOLVED` / `FILTER_EVIDENCE_CLASS_NOT_FOUND` / `REJECT_EVALUATIVE` / `REJECT_BLANK` / `ERROR` |
| `errorCode` | `NO_CORPUS` / `ARTIFACT_UNAVAILABLE` / `EMPTY_ANSWER` / `UNPARSEABLE_ANSWER` / `LLM_FAILED` / `INTERNAL_ERROR`，或模型供应商返回的错误码 |

`items[]`（逐条处置）最多 20 条，`title` ≤ 60 字符、`detail` ≤ 160 字符；事件明细总量超过落库上限时会被裁剪，此时事件里另有 `itemsTruncated=true`（不经本接口下发）。

**状态码**

| 状态 | 触发 | 响应体 |
|---|---|---|
| 400 | `projectId` 缺失或 ≤ 0 | `{ "message": "projectId 无效" }` |
| 500 | 读取知识表失败 | 统一错误体 `{success, errorCode, message, …}`。**不回落为空列表**——接口故障与「确实没有知识」必须可区分 |

### 8.2 POST /knowledge/distill

手动触发**不受语料签名去重限制**（批次末 / 巡检末的自动触发在语料与上次完成时相同时会跳过）。蒸馏为单线程队列，单次约 3–4 分钟；调用方按 `GET /knowledge` 的 `running` 轮询。操作人取当前登录用户，写入事件 `operator`。

**响应 `200`**（受理与未受理同为 200）：

```json
{ "accepted": true, "message": "已提交，蒸馏在后台执行，完成后自动刷新" }
```

`accepted=false` 的情形，`message` 给出原因：蒸馏服务未装配、蒸馏总开关已关闭、应用正在关闭、同项目的蒸馏正在进行中、蒸馏队列已满。

| 状态 | 触发 | 响应体 |
|---|---|---|
| 400 | `projectId` 缺失或 ≤ 0 | `{ "accepted": false, "message": "projectId 无效" }` |

**权限**：与 `POST /api/ai-audit/rag/local/build` 相同——登录态即可，无额外权限注解。项目有可蒸馏语料时会调用一次模型（实测约 2.5 万–3 万 token、3–4 分钟）；没有语料时不调用模型，记 `failed` + `NO_CORPUS`。
