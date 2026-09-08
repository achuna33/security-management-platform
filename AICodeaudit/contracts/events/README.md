# events — 跨服务事件契约（微服务改造 M0）

Redis Streams 事件契约：**Stream 名与事件名一致**（`evt.*`），消息体为单字段
`{"envelope": <EventEnvelope JSON>}`。信封结构见 `schema/envelope.schema.json`，
各事件 payload 结构见 `schema/evt.*.schema.json`，golden 样例见 `fixtures/`。

## 事件清单（v1）

| 事件 | 生产者 | 消费者 | 载荷要点 |
|---|---|---|---|
| `evt.scan.requested` | platform-core | scan-orchestrator | taskId/projectId/revision/engine/rulePackVersion/artifactUri |
| `evt.scan.completed` | scan-orchestrator | finding-registry、ai-audit-service | taskId/status/findingCount/artifactUri |
| `evt.candidates.ready` | scan-orchestrator | ai-audit-service | taskId/candidateIds/confidenceScores |
| `evt.audit.completed` | ai-audit-service | finding-registry | findingId/isVulnerable/auditRef |
| `evt.finding.confirmed` | finding-registry | vuln-ops 同步器、webhook | findingId/upsertPayloadHash |
| `evt.sca.completed` | sca-intel | finding-registry | sbomId/componentVulns |
| `evt.artifact.stored` | 上传入口 | scan-orchestrator | artifactUri/sha256/size |

## 治理规则（沿用 worker-v1）

1. 事件名常量唯一事实源：`backend-common` 的 `com.codeaudit.common.event.AuditEvents`；
   fixtures 是 wire 格式唯一事实源，由 Java 序列化对拍生成/校验（`EventsContractConformanceTest`）。
2. 不兼容变更须升 `payloadSchemaVersion` 并新增 schema 文件，禁止就地修改已发布字段语义。
3. 消费幂等双保险：eventId（信封）SETNX 去重 + 业务自然键（taskId+engine / findingId）upsert。

## 序列化约定

- JSON 字段名 camelCase，与 `EventEnvelope` 属性名一致；
- 空值字段（traceId/partitionKey 为 null 时）**省略不输出**（fastjson2 默认），
  schema 对应字段为可选；
- 消费方必须容忍 payload 中出现未声明字段（前向兼容），未知事件类型记 WARN 后跳过。
