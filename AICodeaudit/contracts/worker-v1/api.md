# worker-v1 API

## 分析 worker（go-analysis-worker :18085 / java-analysis-worker :18083）

| 方法 | 路径 | 说明 | 契约 |
|---|---|---|---|
| POST | `/worker/v1/analysis-runs` | 提交分析 run，body = `AnalysisRequest`，响应 `AnalysisHandle` | `schema/analysis-request.schema.json` |
| GET | `/worker/v1/analysis-runs/{id}` | 轮询状态，响应 `AnalysisStatus` | `schema/analysis-status.schema.json` |
| GET | `/worker/v1/analysis-runs/{id}/result` | 取终态结果，响应 `AnalysisResult` | `schema/analysis-result.schema.json` |
| POST | `/worker/v1/analysis-runs/{id}/cancel` | 取消 run | — |

鉴权：请求头 `X-Worker-Token`（可配 header 名）。server 上下文字段（`scanExecutionContext` / `incrementalScanPlan`）禁止出现在 wire 格式。

## ai-audit worker（ai-audit-worker :18086，contractVersion=ai-audit-1，方案 S4-4a）

CLI 承载薄壳：backend 把 AI_MEM 的 CLI 执行（command/args 模板 + playbook 内联下发）交给独立进程，
失败回落 JVM 内 CLI 并标注 `AI_MEM_WORKER_FALLBACK`。CLI 产物（findings JSON 原文）由 backend 解析（单一来源）。

| 方法 | 路径 | 说明 | 契约 |
|---|---|---|---|
| GET | `/worker/v1/ai-audit/status` | 能力探测 | — |
| POST | `/worker/v1/ai-audit/runs` | 提交 CLI 执行，body = `AiAuditRunRequest`，响应 `AiAuditRunHandle` | `ai-audit/schema/ai-audit-run-request.schema.json` |
| GET | `/worker/v1/ai-audit/runs/{id}` | 轮询状态，响应 `AiAuditRunStatus` | `ai-audit/schema/ai-audit-run-status.schema.json` |
| GET | `/worker/v1/ai-audit/runs/{id}/result` | 取终态结果（payload=CLI 原始产物） | `ai-audit/schema/ai-audit-run-result.schema.json` |
| POST | `/worker/v1/ai-audit/runs/{id}/cancel` | 取消（中断等待即 destroyForcibly） | — |

占位符 `{project}/{target}/{out}/{playbook}` 由 worker 解析；`{out}` 为 worker 侧临时文件，CLI 写入 findings JSON。

## security-agent verifier（security-agent-verifier :18084，contractVersion=security-agent-verify-1）

| 方法 | 路径 | 说明 | 契约 |
|---|---|---|---|
| GET | `/worker/v1/security-agent/status` | 能力探测（templates 清单） | — |
| POST | `/worker/v1/security-agent/verify` | 同步验证单候选，body = `VerifyRequest`，响应 `VerifyResult` | `security-agent/schema/verify-request.schema.json` |
| POST | `/worker/v1/security-agent/verify-batch` | 批量验证（本方案 S3-1）：body = `VerifyBatchRequest`，响应 `VerifyBatchResponse`（下标对齐、逐候选隔离失败） | `security-agent/schema/verify-batch-request.schema.json` |
| POST | `/worker/v1/security-agent/runs` | 异步提交单候选，响应 `VerificationHandle` | 同上 |
| GET | `/worker/v1/security-agent/runs/{runId}` | 轮询，响应 `VerificationRunStatus` | `security-agent/schema/verification-run-status.schema.json` |
| GET | `/worker/v1/security-agent/runs/{runId}/result` | 取验证结果，响应 `VerifyResult`（三态 VERIFIED / DISPROVED / INCONCLUSIVE） | `security-agent/schema/verify-result.schema.json` |
| POST | `/worker/v1/security-agent/runs/{runId}/cancel` | 取消验证 run | — |

鉴权：worker API 走 `X-Worker-Token`（`WorkerAuthInterceptor`）；`/status` 的鉴权收敛见本方案 S3-6。
规划中的 `verify-batch`（本方案 S3）落地时在本文档与 `security-agent/schema/` 同步登记。

## AI_MEM 外置预留（experimental，本方案 S2-3）

`AnalysisRequest` 预留两个可选字段，schema 已标注 experimental，S4 实现时转正：

- `skillBundleRef`：skill/playbook 文档包引用（versioned bundle）；
- `llmProfileRef`：模型档案引用（密钥绝不内联于此字段，S4 走独立 run 级下发通道）。
