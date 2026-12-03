# finding-registry-v1 — 漏洞台账服务对外契约（微服务改造 M3 第一步，契约先行）

> 状态：**REST 面已固化**（2026-09-08 依据现有 Java 实现逆向落 schema + golden fixtures + diff 验收工具；M3 拆分实现按此对拍）
> 来源：总体设计方案 §7 M3「finding/webhook/gate/vulnops 同步迁入独立进程」+ §4.1 事件职责
> 现有域内事件机制（FindingDomainEvent/FindingEventPublisher）在 M3 拆分时升级为跨服务事件。
> 对拍测试：`backend/src/test/java/com/codeaudit/code_audit_backend/contract/FindingRegistryV1ContractConformanceTest.java`

## 1. 事件面（核心，见 ../events/）

### 消费（EventConsumerHandler 注册）

| 事件 | 处理 | 幂等键 |
|---|---|---|
| `evt.scan.completed` | 触发台账合并（对应现 FindingMergeService.mergeTask：taskId/projectId/status/findingCount） | taskId |
| `evt.audit.completed` | 写 AI 审计结论、推进 finding 状态（findingId/isVulnerable/verdict/auditRef） | findingId + auditRef |
| `evt.sca.completed` | 组件漏洞入台账（sbomId/componentVulns） | sbomId |

三个事件的 payload schema 与 fixtures 已在 `contracts/events/` 固化（M0），本服务消费端按其对拍，不重复定义。

### 生产

| 事件 | 触发 | 载荷 |
|---|---|---|
| `evt.finding.confirmed` | 台账终态确认 | findingId/upsertPayloadHash（幂等键）/severity/vulnCode |

## 2. 下游同步（既有语义原样迁移）

- **vuln-ops 同步**：消费 `evt.finding.confirmed` → VulnOpsApiClient `/api/integrations/sast/vulnerabilities/upsert-batch`（幂等 upsert + INTEGRATION_SYNC_TOKEN + 重试调度，语义不变）；
- **webhook 通知**：FindingWebhookNotifier 沿用（消费同一事件）；
- **SLA**：FindingSlaScheduler 随迁（@Scheduled 不变）；
- **质量门禁（gate）**：对外判定 API 化（CI 集成回归口径不变，schema 见 §3）。

## 3. REST 面（现有 controller 迁移，路径不变，对前端零改动）

> 拆分后由网关 `/api/findings/` 前缀路由（M0 已预置 nginx location）。
> 核心对象 schema 与 golden fixtures 已固化（fixtures/ 目录，命名 `rest.*`）；辅助端点随 M3 实施首批补齐。

| 方法 | 路径 | 说明 | schema / fixture |
|---|---|---|---|
| GET | `/api/projects/{projectId}/findings` | 分页台账列表（kind/status/severity/page/size 过滤；**2026-12 增量可选参数见 §3.1**） | finding-list-response |
| GET | `/api/projects/{projectId}/findings/{findingId}` | finding 详情（全量字段，见 finding-dto schema） | finding-dto |
| PATCH | `/api/projects/{projectId}/findings/{findingId}/status` | 单条状态流转（FindingStatus 七值枚举；2026-12 起可选带 `resolutionType`、`statusExpiresAt`，见 §3.2） | finding-update-status-request → finding-dto |
| POST | `/api/projects/{projectId}/findings/batch-status` | 批量状态流转（2026-12 起响应带 `failedIds`） | finding-batch-status-request / -result |
| POST/GET | `/api/projects/{projectId}/findings/{findingId}/comments` | 评论新增/列表 | finding-comment-request / finding-comment |
| GET | `/api/finding-evidence` | 证据查询（analysisRunId/vulnerabilityId/proofStatus），**响应为数组** | finding-evidence |
| POST | `/api/projects/{projectId}/gate/evaluate` | **质量门禁判定（CI 入口），passed 为放行唯一判据** | gate-evaluate-request / -response |
| GET/PATCH | severity、assign、activity、pending-auto-close、diff、backfill、accept-ai-suggestion、confirm/reject-auto-close、ops-metrics | 辅助端点 | finding-update-severity-request / finding-assign-request / finding-activity-log / finding-dto（pending-auto-close、accept/confirm/reject 响应复用）/ finding-diff-response / finding-merge-result / ops-metrics-response |
| GET/PUT | `/api/projects/{projectId}/gate/policy` | 门禁策略读写 | gate-policy（= gate-evaluate-request.policy 的 GatePolicyConfig） |
| GET | `/api/projects/{projectId}/findings/next-step-counts?taskId=&scope=task\|all` | **2026-12 新增**：「下一步」分组计数（超过 3000 条走服务端模式时用） | finding-next-step-counts-response |
| GET | `/api/projects/{projectId}/findings/fix-clusters?taskId=&scope=` | **2026-12 新增**：修复点聚合（数组） | finding-fix-clusters-response |
| GET | `/api/projects/{projectId}/assignable-users` | **2026-12 新增**：可指派用户（数组，启用状态的用户；任何登录用户可读） | finding-assignable-users |
| POST | `/api/projects/{projectId}/findings/{findingId}/ai-dissent` | **2026-12 新增**：不认同 AI，只记流水 `ai_dissent` | finding-ai-dissent-request → finding-activity-log |
| POST | `/api/projects/{projectId}/findings/{findingId}/retest-request` | **2026-12 新增**：提交复测，只记流水 `retest_request` | finding-retest-request-request → finding-activity-log |
| POST | `/api/projects/{projectId}/findings/batch-retest` | **TODO-240 新增**：批量提交复测（≤200 条；只记流水；非已确认计失败） | finding-batch-status-result（同形） |
| GET | `/api/projects/{projectId}/retests/summary?taskId=` | **TODO-240 新增**：复测结论单（只读聚合，三态之和 = total） | retest-summary-response |
| GET | `/api/projects/{projectId}/ai-calibration?windowDays=30` | **TODO-240 新增**：AI 结论与人工结论的一致率（只读聚合） | ai-calibration-response |
| GET | `/api/finding-ledger` | **TODO-240 新增**：跨项目台账（全局「扫描漏洞」页数据源，多值筛选） | finding-ledger-response |
| GET | `/api/finding-ledger/next-step-counts` | **TODO-240 新增**：跨项目下一步计数（groups 恒 10 键零填充 + openBySeverity + overdue） | finding-ledger-next-step-counts-response |
| POST | `/api/usage-events` | **TODO-240 新增**：最小埋点上报（登录即可；恒 204，写入失败只记日志） | usage-event-request |

### 3.1 台账列表的增量参数与轻量行（2026-12，结果体验重做）

全部为增量可选参数；既有 `kind/status/severity/page/size` 行为不变（`size` 现上限 500，响应里的 `page/size` 回的是生效值）。

| 参数 | 取值 | 语义 |
|---|---|---|
| `view` | `light` | 响应行不带 `aiAuditResult`（其余字段照常）；需要全文按 id 单独取。不传 = 完整行 |
| `seenInTaskId` | Long | 只返回「在该任务出现记录里的台账」= 本次扫描检出。任务早于出现记录机制（`finding_task_presence` 没有它的记录）时回退为该任务快照行关联的台账；两者都没有返回空页 |
| `ids` | 逗号分隔 Long | 只返回这些台账行（处置后局部刷新）。页码归零、一次取回，行数仍受 `size` 约束；最多 2000 个 |
| `aiConclusion` | `vulnerable` \| `not_vulnerable` \| `unaudited` | 按「下一步」同一套 AI 结论分类过滤（豁免、审计失败先于子串分类）：豁免（不适用/代码豁免）与审计失败**不**算 `not_vulnerable`。其余取值暂不支持，返回 400 |
| `assigneeUserId` | Long | 按负责人过滤 |
| `overdue` | `true` | `dueDate < 今天` 且 `status IN (open, confirmed)` |
| `keyword` | 字符串 | `vulnNo` 或 `title` 不区分大小写包含（`% _ \` 按字面匹配） |
| `nextStep` | 七个分组值之一 | 按「下一步」服务端过滤（规则与前端逐条同源：`NextStepResolver` + `fixtures/next-step.vectors.json`） |
| `orderBy` | `severity` \| `firstSeen` \| `lastSeen` \| `dueDate` | 缺省 `lastSeenAt DESC`。`severity`：CRITICAL→LOW 升序；`dueDate`：升序、没有截止日期的排最后；`firstSeen`：首次出现倒序 |

响应另带 `aiAuditEnabled`（项目 AI 审计总开关，项目配置为 NULL 时按 true）与 `notifyApplicable`
（**TODO-240**：本项目能否通报到漏洞运营——集成已配置 ∧ 项目所属系统的映射 CONFIRMED；只有为 true 时
「已确认且未通报」才归入「待通报」，缺省按 false）。`nextStep` 自 TODO-240 起接受全部 **10 个分组**
（`pending_notify` / `pending_retest` / `follow_up` 三个为增量，顺序同 `NextStepResolver.ALL_STEPS`；
过滤与行字段用同一套派生——「待通报 / 待复测」的筛选与行上的标记不会互相矛盾）。

**行增强字段（TODO-240 增量）**：`retestRequestedAt`（最近一次「发起复测」的时间，取处置流水
`action=retest_request` 的最大时间；没发起过为 null）与 `retestPending`（已确认、发起过复测，且之后
还没有完成的正式扫描——后端算好，前端不自己推断）。列表、详情、处置类接口返回的单行一致。

**行增强字段**（light 与非 light 都带；列表、详情、处置类接口返回的单行、待复核列表一致——前端会用处置接口返回的行整行替换列表里的那一行）：

- 实体列透出：`reviewReasonCode`、`lastStatusChangedAt`、`lastStatusChangedBy`、`statusExpiresAt`。
- 代表快照行派生（代表行 = `auditTask.id` 最大的一行，同任务取 id 最小）：`snapshotId`、`diffStatus`、`vulnType`、`engineVerdict`（`proof_status` 原值）、`confidenceScore`、`chainCount`（该台账下快照行数）。
- 代表行最新 `finding_evidence` 派生（与 `/api/defects` 行同一算法）：`pathTotal`、`pathCompleted`、`inputSourceMark`。
- `aiAuditedTaskId` = `aiAuditResult.pathResults[].auditTaskId` 的最大值；`assigneeName` = 负责人用户名。

**取不到就是 null，不伪造默认值**：没有快照行的台账（历史发现行已清理的待复核条目、部分巡检行）没有 `snapshotId/vulnType/engineVerdict/chainCount`；没有证据的行没有 `pathTotal/pathCompleted/inputSourceMark`。唯一例外是 `requiresLlmScreening`：没有命中即 `false`（沿用发现看板口径）。

### 3.2 处置增量（2026-12）

- `PATCH …/status` 请求体另可带 `resolutionType` 与 `statusExpiresAt`：
  - `resolutionType`：既有三选不变；**`fixed` 下另可显式传 `code_fixed`（扫描已验证的修复）或 `manual_closed`（未经复测，缺省）**——此前 `code_fixed` 被忽略、一律落 `manual_closed`，界面会把已验证的修复错标成「未经复测」。
  - `statusExpiresAt`：只有 `status=risk_accepted / ignored` 时写入；其它状态忽略并清空。接受 ISO 日期时间（可带时区偏移）或纯日期（按当天 23:59:59 到期）；不传 = 不改动现有到期时间；新填的值早于当前时间返回 400。到期后 `FindingRiskAcceptanceExpiryScheduler` 每天一次把 `risk_accepted` 重开为 `open`（流水 `status_change`，备注「风险接受已到期」，清空 `resolutionType`）。`ignored` 的到期只存储、不自动重开（待产品定）。
- `POST …/batch-status` 响应新增 `failedIds`（与 `failed` 同数的失败台账 id）。
- `GET …/pending-auto-close?view=light`：不带 `aiAuditResult`，按严重程度（CRITICAL→LOW）升序、再按 `lastAbsentAt` 降序。不带 `view` 保持既有行为。
- `GET …/diff`：`added/fixed/regressed` 每行补 `vulnNo` 与 `title`（按行里的 `findingId` 批量查台账，台账已不在则不补）。
- `POST …/ai-dissent`（`{reason}` 必填、≤500 字）与 `POST …/retest-request`（`{remark}` 可选、请求体可省）：只写一条流水，不改状态，返回该 `FindingActivityLogDTO`。
- `GET …/ops-metrics` 响应新增 `policy: { riskAcceptanceDefaultDays, aiAutoApplySuggestion }` 与
  `progress`（**TODO-240** 处置进度，字段见 ops-metrics-response schema）：`pending` =「待你处理」八个分组之和；
  `handledToday` / `dailyAverage7d` = 今天（近 7 天）第一次拿到人工结论的条数（口径与 ai-calibration 的
  人工结论一致）；`daysRemaining` = 按日均速度清完待处理还要多少天（pending=0 为 0，日均=0 为 null）；
  `overdue` = `sla.overdue`；`firstConclusionMedianHours` = 首次出现 → 第一条人工结论的时延中位数（小时，
  负值按 0），无样本为 null。
- `POST …/findings/batch-retest`（**TODO-240**，`@PreAuthorize(canUpdate)`，body `{findingIds, remark?}`、
  上限 200）：对每条调用既有 `requestRetest` 语义——只记流水、不改状态；非已确认（confirmed）的计失败；
  响应与 batch-status 同形（`updated` / `failed` / `failedIds`）。
- `PUT|PATCH /api/vulnerabilities/{id}/status`：操作人取当前登录用户名（拿不到才回退 `api`）；请求体新增可选 `remark`、`resolutionType`，透传到台账流转。

### 3.3 出错响应与服务端权限（2026-12）

- 台账接口出错时带 JSON 响应体 `{ "message": "...", "status": 4xx }`（schema：finding-error-response），状态码仍用 400 / 404 / 409。覆盖：`GET …/findings/diff`、`GET …/findings/{findingId}`、`PATCH …/status|severity|assign`、`POST …/comments|batch-status|accept-ai-suggestion|confirm-auto-close|reject-auto-close|ai-dissent|retest-request`、`PUT|PATCH /api/vulnerabilities/{id}/status`、`DELETE /api/vulnerabilities/{id}`。
- 写权限（`@PreAuthorize("@findingAuthz.canUpdate()")`，要求 `ROLE_SUPER_ADMIN` 或 `perm:vulnerability:update_status`）：上面全部处置写端点，含 `PUT|PATCH /api/vulnerabilities/{id}/status`（同属状态流转，留着就是绕过口）。读端点（列表、详情、流水、评论列表、聚合、可指派用户）保持登录可读。
- `DELETE /api/vulnerabilities/{id}`：要求 `ROLE_SUPER_ADMIN` 或 `perm:vulnerability:delete`；该行已关联台账（`findingId != null`）时拒绝，409 + 原因。
- 开关 `finding.server-authorization-enabled`（默认开）：关闭即回到只要求登录的旧行为。

## 4. 数据所有权（方案 §4.2）

MySQL `finding` schema 独占：finding/project_finding/finding_evidence/webhook_*/gate_* +
vuln-ops 同步游标。**唯一数据关系破坏点**：finding 与 scan_result 跨 schema 禁 FK，
以 finding 携带 scanTaskId 弱引用 + 事件载荷补齐——拆分前后同任务 finding 明细 diff
为 M3 专项验收（方案 §6.3）。

## 5. 拆分前后 diff 对拍工具（M3 专项验收，已交付）

- `tools/export-findings.sql`：对拍导出模板（同一 project + task 范围、相同列序，fingerprint 为自然键）；
- `tools/finding_diff_check.py`：diff 对拍脚本——默认全字段严格比对，差异必须逐条白名单归因
  （`{fingerprint, field, reason}`），过期白名单条目同样判 FAIL（防止掩盖未来差异）；
  退出码 0 = 零差异或全部归因，1 = 存在未归因差异；
- 已自测 5 场景：完全一致 PASS、改值无白名单 FAIL、改值有白名单 PASS、过期白名单 FAIL、新增行 FAIL。

## 6. 固化清单（2026-09-08 完成）与待补

- [x] 消费事件的 payload schema/fixtures 复用 `contracts/events/`（3 事件 M0 已固化）
- [x] ProjectFinding/FindingEvidence 核心对象 schema + golden fixtures（11 个 fixture / 10 个 schema）
- [x] gate 判定 API schema（请求含 GatePolicyConfig 全策略面；响应含 summary/blocking/componentBlocking，passed/blocked 双 fixture）
- [x] 拆分前后 finding 明细 diff 对拍脚本（tools/）
- [x] 对拍测试 `FindingRegistryV1ContractConformanceTest`（fixture↔schema 双向配对 + required/enum + 数组根支持 + 工具存在性，负向探针验证可拦截非法枚举值）
- [x] 辅助端点独立 fixtures（2026-09-08 完成：activity/diff/backfill/ops-metrics/assign/severity/pending-auto-close/gate-policy 共 7 schema + 8 fixtures，契约达 17 schema + 19 fixtures；负向探针验证可拦截非法枚举值）
- [ ] `evt.finding.confirmed` 生产侧 Java 实现对拍（M3 拆分落地时随消费者接入）

## 7. 管理视角聚合（2026-12，台账口径）

> 设计稿：`docs/vulnerability-result-experience-redesign.md` §7.5「管理视角」、§12.3 P1。
> 既有 `GET /api/dashboard/stats` 是 `vulnerabilities` 表全表毛数，**行为与字段不变**（CI 与既有页面在用）；本节是新增的台账口径，供仪表盘默认展示。

| 方法 | 路径 | 说明 | schema / fixture |
|---|---|---|---|
| GET | `/api/dashboard/governance` | 所辖范围的台账口径聚合：高危未关闭、逾期、7 日内到期、较上次新增、扫描不完整的系统数 | dashboard-governance-response / `rest.dashboard.governance-response` |

**查询参数**（都可省；都不给 = 全部）

| 参数 | 类型 | 说明 |
|---|---|---|
| `businessLineId` | Long | 只看这条业务线。业务线不存在 → 404 |
| `systemId` | Long | 只看这个系统。系统不存在、或不在给定的业务线下 → 404 |

**响应三段**：`totals`（合计）、`systems[]`（逐系统）、`businessLines[]`（逐业务线）。系统与业务线 → 项目的关联沿用 `/api/systems/{id}/overview` 的同一映射（`systems.business_line_id`、`projects.system_id`）。

**口径**（与 `GovernanceDashboardDTO` / `GovernanceQueryRepository` 的注释同源；H2 契约测试逐条锁定）

| 字段 | 定义 |
|---|---|
| `open` | 未关闭 = 处理状态 ∈ {open, confirmed, fixed_candidate} |
| `confirmed` | 处理状态 = confirmed |
| `criticalOpen` / `highOpen` | 未关闭且严重程度 = CRITICAL / HIGH（大小写宽容；已关闭的严重 / 高危不计） |
| `overdue` | 有截止日期且早于今天、状态 ∈ {open, confirmed} |
| `dueWithin7Days` | 截止日期在今天起 7 天内（含今天与第 7 天）、状态 ∈ {open, confirmed} |
| `pendingReverify` | 状态 = fixed_candidate（待复核修复） |
| `riskAccepted` | 状态 = risk_accepted |
| `newSincePrevious` | 各项目最近一次成功正式扫描（`status=success`、`taskKind=SCAN`）的 `FindingDiffService.diffFromPrevious(projectId, taskId).summary.added` 之和；首次扫描没有基线按 0；取不到按 0 |
| `diffAvailable` | 所有有扫描的项目都取到了版本对比。为 `false` 时 `newSincePrevious` 偏小（至少一个项目对比失败，如前后两次扫描引擎不同） |
| `incompleteScans` | 最近一次成功扫描不完整的系统数：`resultSummary.completeness` 不是 COMPLETE，或带截断 / 超时 / 解析失败 / 执行失败类的 warning。**系统内任一项目的最近扫描不完整即计入** |
| `lastScanAt` / `lastScanTaskId` | 系统内各项目最近一次成功扫描中最晚的一次（`yyyy-MM-dd'T'HH:mm:ss`）；从未扫描为 `null` |
| `lastScanComplete` | 系统内每个项目的最近一次成功扫描都完整才为 `true`；从未扫描为 `false`（用 `lastScanAt == null` 区分「未扫描」与「扫描不完整」，未扫描**不**计入 `incompleteScans`） |
| `incompleteReasons` | 最近一次成功扫描未完成的类别（中文，系统内各项目去重；与报告「扫描完整性」小节同词表）；完整或从未扫描为 `[]` |
| `diffFromPrevious` | `{added, fixed, regressed, diffAvailable, baselineAvailable}`：系统内各项目求和；`baselineAvailable` = 至少一个项目有可比的上一次扫描 |

**排序**：`systems[]` 与 `businessLines[]` 均按 严重未关闭 → 高危未关闭 → 逾期 → 7 日内到期 → id 升序。

**数据权限**：与 `/api/dashboard/stats`、`/api/systems/{id}/overview` 一致——登录可读，没有用户级数据范围过滤（现有这两个接口也没有）。

**出错**：`404` `{success:false, errorCode, message}`（message 形如「系统不存在: 404」「业务线不存在: 77」「系统 #3 不在业务线 #5 下」）；`500` 统一错误体。

**性能**：台账只走一条按项目分组的聚合查询（sum + group by），系统 / 项目 / 扫描任务走窄列投影，台账行不进内存。「较上次新增」逐项目调用台账域版本对比，其结果受 `finding.diff.cache-*` 的短期缓存保护；单项目失败不拖垮整个仪表盘。

## 8. 报告导出预估与处理状态筛选（2026-12）

> 设计稿 §7.5「报告」：导出前显示预计条数和 2000 上限；按处理状态筛选。

| 方法 | 路径 | 说明 | schema / fixture |
|---|---|---|---|
| GET | `/api/vulnerabilities/report/estimate` | 导出前预估：与导出相同的范围与筛选，返回 `{total, limit}` | vulnerability-report-estimate-response / `rest.vulnerabilities.report-estimate-response` |
| POST | `/api/vulnerabilities/report` | 既有 Word 报告导出；请求体新增可选 `statuses`（其余字段不变） | — |

**`GET /api/vulnerabilities/report/estimate`** 列表型筛选按**重复键**的查询串绑定（Spring 对 `List<String>` 的标准绑定），所有筛选都可省（= 不限）：

```
GET /api/vulnerabilities/report/estimate?projectId=1&taskId=500
    &types=SQL_INJECTION&types=XSS
    &severities=HIGH&severities=CRITICAL
    &aiStates=CONFIRMED&aiStates=NEEDS_REVIEW
    &statuses=open&statuses=confirmed
```

| 参数 | 说明 |
|---|---|
| `projectId` | 必填；缺失 400 |
| `taskId` / `engine` | 可选；`taskId` 指定的任务必须存在（否则 404）且已成功完成（否则 409）。解析口径同 `GET /api/defects` |
| `types` | 漏洞类型码（归一后精确匹配） |
| `severities` | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW`（宽容归一） |
| `aiStates` | `CONFIRMED` / `NEEDS_REVIEW` / `UNAUDITED` / `REJECTED`；未知值 400 |
| `statuses` | **新增**。`open` / `confirmed` / `fixed_candidate` / `false_positive` / `fixed` / `ignored` / `risk_accepted`；大小写与首尾空白宽容归一，未知值 400；空白项忽略 |

响应 `200`：

```json
{ "total": 123, "limit": 2000 }
```

- `total`：当前范围与筛选下的条数，与导出同口径（同一段取数与筛选逻辑，含处理状态）。**超限不是错误**，`total` 如实返回，由前端提示缩小范围。
- `limit`：收录上限，取 `vulnerability.report.max-findings`（默认 2000）。
- `total = 0` 也是 200（导出此时返回 400「没有可导出的漏洞」，预估不拒绝）。
- 出错沿用导出的纯文本错误体：400 / 404 / 409 / 500。

**`POST /api/vulnerabilities/report` 的增量**（既有契约不变，只加可选字段）

- 请求体新增可选 `statuses: string[]`（取值与归一同上），与类型 / 等级 / AI 状态**叠加**（「且」）；不传时行为与此前完全一致。
- 处理状态取台账（`project_findings`）：按漏洞行的 `findingId` **按页批量**查询（每页最多 500 行，一页一次批量查，不逐行查）；未关联台账、或台账行已不存在的行按快照行状态筛选。
- Word 报告内容的变化（同一版本一起交付，前端无需配合）：
  - 概述新增「按处理状态分布」表与一句「按处理状态：…」，概述句与封面「筛选条件」带处理状态；
  - 概述新增「扫描完整性」小节：取报告范围对应扫描任务的 `resultSummary.completeness` 与 `warnings[]`，写明完整 / 部分完成及未完成的类别与计数，并固定一句「未分析的范围不能当作没有漏洞。」；没有记录时写「未记录扫描完整性」，不默认完整；
  - 「口径说明」新增「统计口径」：报告按扫描任务 #N 的扫描结果统计（与漏洞列表页同一取数口径），**不含**台账里历史遗留、本次未报出的条目；
  - 详情章节每条漏洞的基本信息表新增一行「负责人 / 截止日期」（取台账；没有写「—」）；
  - AI 生成内容带标识：「AI 分析」「复现与利用」「修复建议（模型给出时）」标题后加「（AI 生成，未经人工确认）」；「复现与利用」节首固定「以下步骤由 AI 根据静态分析生成，未经实际环境验证。」；PoC 题注改为「PoC 请求（未验证；平台未发送请求）」。

**批次审计报告**（`audit/ai/report`，非 REST 契约，此处备查）：明细表「结论」「判定」两列统一词表——存在漏洞 / 不是漏洞（含「不是漏洞（第三方代码豁免）」）/ 需人工复核 / 还不确定 / 未审计；不再出现 `CONFIRMED`、`NEEDS_REVIEW` 等裸英文枚举或「判定码 XXX」。报告章节结构不变。

## 9. 结果体验 v2（TODO-240，2026-12）：复测闭环 / AI 校准 / 跨项目台账 / 最小埋点

> 设计稿：`docs/vulnerability-result-experience-v2-design.md` §6.1–§6.5、§8。只增不改：既有接口路径与参数语义不变。

### 9.1 复测闭环（只读聚合 + 一个批量动作）

**口径**（`FindingFollowUpFacts` / `RetestSummaryService`，与前端 nextStep.ts 同源）：

| 字段 | 定义 |
|---|---|
| 「发起过复测」 | 处置流水有 `action=retest_request`（`POST …/retest-request` 只记流水不改状态）；时间取该台账最近一次 |
| 「完成的正式扫描」 | `audit_tasks.status=success` 且 `task_kind=SCAN`（对话快照不算，TODO-114 口径）；按开始时间升序为复测时间轴 |
| 行字段 `retestRequestedAt` | 该台账最近一次复测请求时间；没发起过为 null |
| 行字段 `retestPending` | status=confirmed ∧ 有复测请求 ∧ 请求之后没有开始时间更晚的成功正式扫描 |
| `GET …/retests/summary` 名单 | `retestRequestedAt < 本次扫描开始时间`，且本次是请求之后**第一次**成功的正式扫描（请求与本次之间扫过的归那一轮） |

**三态**（`conclusion`，之和恒等于 `total`）：

- `detected` 再次检出：`finding_task_presence` 有本次的记录（兜底 `lastSeenTaskId == taskId`）；
- `not_detected` 未再检出：没有出现记录 ∧ 生命周期管线为本次记录过缺席（`lastAbsentTaskId == taskId` / `absence_evidence.absentTaskId == taskId` / 已因此转成 `fixed_candidate`/`fixed`）∧ 本次与基线可比；`evidenceLevel` = 缺席证据强度（strong / medium / weak / unknown）；
- `undetermined` 无法判定：其余；`reasonCode` = `not_comparable`（无基线或守卫阻断，`reason` 用 `FindingLifecycleGuard` 的原因翻译成用户语言）或 `no_presence_record`（没有出现记录也没有缺席判定——可能是扫描范围未覆盖）。不可比时除再次检出外一律 undetermined。

不写任何状态、不发事件、不动 diff 缓存；「未再检出」仍要走既有的「待复核修复」由人确认，界面不出现「通过 / 已验证」。`taskId` 归属校验：任务不属于该项目 404 `{message,status}`；非成功任务 409；对话快照 400。不给 `taskId` 时取项目最近一次成功的正式扫描；名单 > 2000 时 `truncated=true` 且 items 截断。

**批量动作**：`POST /api/projects/{id}/findings/batch-retest`（`@PreAuthorize(canUpdate)`，body `{findingIds, remark?}`、上限 200）——对每条调用既有 `requestRetest` 语义（只记流水、不改状态）；非已确认的计失败；响应与 batch-status 同形（`updated` / `failed` / `failedIds`）。

### 9.2 AI 校准（只读聚合）

`GET /api/projects/{id}/ai-calibration?windowDays=30`（窗口非正按缺省 30）。只统计「AI 结论早于人工处置」的样本：

- AI 结论用 `NextStepResolver.aiVerdictOf` 归一（白名单值是带全角感叹号的「存在漏洞！」「不是漏洞！」），只取 `vulnerable` / `not_vulnerable` 两类终局结论；uncertain / unaudited / failed / exempt 不计；
- AI 审计时间 = `vulnerability_audit_paths` 里该台账全部路径行的最后更新时间（AI 结论写回时刷新，未刷新过的行退回创建时间），经快照行 `finding_id` 关联聚合取得——**不在 SQL 里读 `ai_audit_result` MEDIUMTEXT**；
- 人工结论时间 = 处置流水**第一条**构成人工结论的记录（`status_change` 且 `after.status ∈ {confirmed, false_positive, ignored, risk_accepted, fixed}`，或 `auto_close_confirm`——自动关闭的人工确认也算人工；`ai_auto_apply` 不是人工）；样本按这条时间过滤窗口；
- 人工方向按台账**当前**状态：是漏洞 = confirmed / fixed；不是漏洞 = false_positive；ignored / risk_accepted 不是真伪判断，不计样本；`agree` = AI 与人工同向；
- `rate` = 与人工一致的比例（0–1，两位小数）；样本 < 30（`minSamples`）为 null——前端显示「样本不足（n=12），暂无一致率」；类型取代表快照行漏洞类型码，退回标题解析，取不到 UNKNOWN；解析失败 / 脏数据跳过单条，不让整页 500。

### 9.3 跨项目台账（全局「扫描漏洞」页）

`GET /api/finding-ledger` 与 `GET /api/finding-ledger/next-step-counts`（权限口径与 `GET /api/vulnerabilities` 一致，登录可读；无新增权限键）。行 = 单项目列表同形的 `ProjectFindingDTO`（经 `FindingRowEnhancer.enrich` + 复测派生），逐行另带 `projectName` / `systemName` / `notifyApplicable` / `aiAuditEnabled`（各项目不同，不放响应层）。

| 参数 | 说明 |
|---|---|
| `page` / `size` | 0 起；默认 20、上限 500 |
| `view` | `light`（不带 aiAuditResult）；缺省同 light |
| `kind` | 单值 |
| `severity` / `severities` | 单值与逗号多值，可同时给（合并去重）；别名归一（moderate→MEDIUM、严重/高危/中危/低危→对应码）；非法值 400 |
| `status` / `statuses` | 单值与逗号多值，合并去重；非法值 400（FindingStatus 七值） |
| `aiConclusion` | vulnerable / not_vulnerable / unaudited（与单项目同一套分类） |
| `assigneeUserId` / `overdue` / `keyword` | 同单项目 |
| `nextStep` | 全部 10 个分组；服务端派生后转 id 集过滤 |
| `orderBy` | severity / firstSeen / lastSeen / dueDate；缺省 severity（严重程度升序 + 最近出现降序，同单项目 light 视图） |
| `projectIds` | 逗号分隔；项目不存在 400 |
| `businessLineId` / `systemId` | 范围筛选，映射与治理面板同一套（`systems.business_line_id`、`projects.system_id`） |

`next-step-counts` 响应：`groups`（10 键零填充）、`reasonBuckets`、`scopeTotal`、`openBySeverity`（未关闭 = open/confirmed/fixed_candidate，按 CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN）、`overdue`。

### 9.4 最小埋点

`POST /api/usage-events`（登录即可；无 `@PreAuthorize`，匿名由安全配置拦）。body 即一条事件 `{type, projectId?, taskId?, findingId?, props?}`：`type` 必须匹配 `^[a-z][a-z0-9_]{0,63}$` 否则 400；`props` 序列化超过 4096 字符整体丢弃（只留类型）；操作人用 `LogUtils.resolveUsername()`；恒返回 204，写入失败只记 warn 日志——埋点永不影响主流程。存储：新表 `usage_events`（索引 `(event_type, created_at)`），ddl-auto 建表，不动 docker schema.sql。

### 9.5 通报载荷的修复建议过滤（B9）

`VulnOpsFindingSyncService` 组装 SAST / agent 载荷时，`fixSuggestion` 经 `FindingFixSuggestion.resolve` 过滤：空值、等于规则名（优先与规则目录集合比对——backend 侧经 `SastRuleNameSupplier` 供数，缺失时退回与标题 / 漏洞名 / 规则名字段比对）、等于标题或漏洞名、等于 4 句占位句（「查看证据链并修复 Sink」「根据值流证据修复 Source 到 Sink 的传播路径」「参见规则描述中的修复建议。」「按 playbook 核对入口、鉴权、对象范围与副作用后修复。」）都不算建议；规则建议无效时回填 AI 审计结果里的 `fix_suggestions`（含别名「修复建议」「修复方案」；聚合结果取代表路径的嵌套字段，判别规则同前端 `repairAdvice.ts`），再没有就不带 `fixSuggestion`，且 `buildSastVulContent` 不输出「5. 修复建议」一节。

### 9.6 治理面板增量（B6）

`GET /api/dashboard/governance` 的 `totals` 新增：`firstConclusionMedianHours`（范围内首次人工结论时延中位数，小时，无样本 null）、`pendingNotify`（已确认 ∧ 能通报 ∧ 未 synced）、`pendingRetest`（口径同 §9.1）、`aiAgreement{samples, agree, rate}`（各项目相加后判 30 样本阈值）。全部有界聚合：已确认+有复测请求一条 group by、成功扫描时间一条窄列投影、待通报一条 group by、人工结论一条流水投影、一致率复用 AiCalibrationService 的跨项目聚合；不按项目循环查全量。缺失为 null / 0，不中断仪表盘。
