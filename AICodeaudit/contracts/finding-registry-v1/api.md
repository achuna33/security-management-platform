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
| GET | `/api/projects/{projectId}/findings` | 分页台账列表（kind/status/severity/page/size 过滤） | finding-list-response |
| GET | `/api/projects/{projectId}/findings/{findingId}` | finding 详情（33 字段全量） | finding-dto |
| PATCH | `/api/projects/{projectId}/findings/{findingId}/status` | 单条状态流转（FindingStatus 七值枚举） | finding-update-status-request → finding-dto |
| POST | `/api/projects/{projectId}/findings/batch-status` | 批量状态流转 | finding-batch-status-request / -result |
| POST/GET | `/api/projects/{projectId}/findings/{findingId}/comments` | 评论新增/列表 | finding-comment-request / finding-comment |
| GET | `/api/finding-evidence` | 证据查询（analysisRunId/vulnerabilityId/proofStatus），**响应为数组** | finding-evidence |
| POST | `/api/projects/{projectId}/gate/evaluate` | **质量门禁判定（CI 入口），passed 为放行唯一判据** | gate-evaluate-request / -response |
| GET/PATCH | severity、assign、activity、pending-auto-close、diff、backfill、accept-ai-suggestion、confirm/reject-auto-close、ops-metrics | 辅助端点 | finding-update-severity-request / finding-assign-request / finding-activity-log / finding-dto（pending-auto-close、accept/confirm/reject 响应复用）/ finding-diff-response / finding-merge-result / ops-metrics-response |
| GET/PUT | `/api/projects/{projectId}/gate/policy` | 门禁策略读写 | gate-policy（= gate-evaluate-request.policy 的 GatePolicyConfig） |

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
