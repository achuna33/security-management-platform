# finding-registry-v1 — 漏洞台账服务对外契约（微服务改造 M3 第一步，契约先行）

> 状态：骨架（依据现有 Java 实现逆向固化；M3 拆分实现按此对拍）
> 来源：总体设计方案 §7 M3「finding/webhook/gate/vulnops 同步迁入独立进程」+ §4.1 事件职责
> 现有域内事件机制（FindingDomainEvent/FindingEventPublisher）在 M3 拆分时升级为跨服务事件。

## 1. 事件面（核心，见 ../events/）

### 消费（EventConsumerHandler 注册）

| 事件 | 处理 | 幂等键 |
|---|---|---|
| `evt.scan.completed` | 触发台账合并（对应现 FindingMergeService.mergeTask：taskId/projectId/status/findingCount） | taskId |
| `evt.audit.completed` | 写 AI 审计结论、推进 finding 状态（findingId/isVulnerable/verdict/auditRef） | findingId + auditRef |
| `evt.sca.completed` | 组件漏洞入台账（sbomId/componentVulns） | sbomId |

### 生产

| 事件 | 触发 | 载荷 |
|---|---|---|
| `evt.finding.confirmed` | 台账终态确认 | findingId/upsertPayloadHash（幂等键）/severity/vulnCode |

## 2. 下游同步（既有语义原样迁移）

- **vuln-ops 同步**：消费 `evt.finding.confirmed` → VulnOpsApiClient `/api/integrations/sast/vulnerabilities/upsert-batch`（幂等 upsert + INTEGRATION_SYNC_TOKEN + 重试调度，语义不变）；
- **webhook 通知**：FindingWebhookNotifier 沿用（消费同一事件）；
- **SLA**：FindingSlaScheduler 随迁（@Scheduled 不变）；
- **质量门禁（gate）**：对外判定 API 化（CI 集成回归口径不变）。

## 3. REST 面（现有 controller 迁移，路径不变）

`ProjectFindingController` / `FindingEvidenceController` / `DefectController`（及 gate 相关端点）——
拆分后由网关 `/api/findings/` 前缀路由（M0 已预置 nginx location）；
**对前端零改动**。详细端点 schema 在 M3 实施首批固化（golden fixtures 沿用 worker-v1 模式）。

## 4. 数据所有权（方案 §4.2）

MySQL `finding` schema 独占：finding/project_finding/finding_evidence/webhook_*/gate_* +
vuln-ops 同步游标。**唯一数据关系破坏点**：finding 与 scan_result 跨 schema 禁 FK，
以 finding 携带 scanTaskId 弱引用 + 事件载荷补齐——拆分前后同任务 finding 明细 diff
为 M3 专项验收（方案 §6.3）。

## 5. 待补（M3 实施首批）

- [ ] 消费 handler 的 payload schema fixtures（3 事件）
- [ ] ProjectFinding/FindingEvidence 端点 OpenAPI + golden
- [ ] gate 判定 API schema
- [ ] 拆分前后 finding 明细 diff 对拍脚本（验收工具）
