# worker-v1 API

## 分析 worker（go-analysis-worker :18085 / java-analysis-worker :18083）

| 方法 | 路径 | 说明 | 契约 |
|---|---|---|---|
| POST | `/worker/v1/analysis-runs` | 提交分析 run，body = `AnalysisRequest`，响应 `AnalysisHandle` | `schema/analysis-request.schema.json` |
| GET | `/worker/v1/analysis-runs/{id}` | 轮询状态，响应 `AnalysisStatus` | `schema/analysis-status.schema.json` |
| GET | `/worker/v1/analysis-runs/{id}/result` | 取终态结果，响应 `AnalysisResult` | `schema/analysis-result.schema.json` |
| POST | `/worker/v1/analysis-runs/{id}/cancel` | 取消 run | — |
| POST | `/worker/v1/ast-dump` | 同步导出单文件 `go/ast` 文本 dump（独立并发闸，不占 analysis-runs 槽位；语法错误走 200 + `parseError=true`） | `schema/ast-dump-request.schema.json` / `schema/ast-dump-response.schema.json` |
| POST | `/worker/v1/symbol-at` | 同步解析单文件内偏移处标识符（语法级，供「跳转到定义」；未命中/语法错误走 200 + `found=false`） | `schema/symbol-at-request.schema.json` / `schema/symbol-at-response.schema.json` |
| GET | `/worker/v1/capabilities` | 能力发现（仅 Worker 进程内能力；`ast.dump` / `symbol.at` / `analysis.runs` 等；可选 `auditDialect` 结构化审计方言，**不含** LLM 提示词正文；不含 Server 图读） | `schema/capabilities-response.schema.json` |

鉴权：请求头 `X-Worker-Token`（可配 header 名）。server 上下文字段（`scanExecutionContext` / `incrementalScanPlan`）禁止出现在 wire 格式。

交互能力位（Inspect SPI，见 `docs/language-analysis-inspect-spi-design.md`）：

| 能力 id | 端点 | sync | 说明 |
|---|---|---|---|
| `ast.dump` | `POST /worker/v1/ast-dump` | true | 单文件 AST 文本；Go 已实现 |
| `symbol.at` | `POST /worker/v1/symbol-at` | true | 偏移处标识符解析（跳转定义第一步）；Go、Python 已实现（两者 `declLine` 语义不同，见 `docs/language-analysis-inspect-spi-design.md` §4：Go 给被引用符号的定义行；Python 给最外层定义的行，Server 门面不采信它做跳转） |
| `analysis.runs` | `POST /worker/v1/analysis-runs` | false | 全量异步分析 |
| `callgraph.file.sync` | （预留） | true | 单文件即时调用图；未实现 |

`callgraph.file.read` 为 **Server** 能力（Neo4j），不出现在本 Worker capabilities 响应中。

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

## 错误响应（TODO-017，全部 worker HTTP 端点统一）

所有 HTTP worker（分析 worker / ai-audit worker / security-agent verifier）失败时输出**同一失败体**，
字段与平台 `AICodeaudit/docs/api/errors-and-conventions.md` 统一失败契约同构；`requestId` / `details` 为可选。
run 内分析失败**不走** HTTP 错误体，以状态终态（`state=FAILED` + `message`）带内表达，由调用方轮询获得。

```json
{
  "success": false,
  "errorCode": "SCAN_RESOURCE_BUSY",
  "message": "worker queue is full",
  "retryable": true,
  "requestId": "a1b2c3d4"
}
```

- 契约：`schema/error.schema.json`（`errorCode` 值域 = 平台 `ErrorCode` 枚举的 worker 子集）。
- golden：`fixtures/error-*.json`（每码一个，`retryable` 语义跨语言以 fixture 为准绳）。
- 历史形态 `{"error":"unauthorized"}`（三 Java worker 拦截器 / Go `writeError`）自本契约起退役。

### worker 错误码表（wire 与平台枚举一致）

| wire `errorCode` | HTTP | retryable | 场景（高频失败路径） |
|---|---|---|---|
| `UNAUTHORIZED` | 401 | false | `X-Worker-Token` 缺失或不匹配 |
| `VALIDATION_FAILED` | 400 | false | 请求体不可解析 / 缺必填字段（`artifactPath`、verify request 等）/ Bean 校验失败 |
| `NOT_FOUND` | 404 | false | `runId` / `analysisRunId` 不存在 |
| `CONFLICT` | 409 | false | `analysisRunId` 重复提交 |
| `SCAN_RESOURCE_BUSY` | 409 | true | worker 队列已满 / 并发槽占满（调用方可退避后重新提交） |
| `WORKER_RESULT_NOT_READY` | 409 | false | run 未到 `COMPLETED` 终态即取 result（语义为"继续轮询"，不是重发同一请求） |
| `WORKER_RESULT_EXPIRED` | 410 | false | run 已按 TTL 清理（go worker GO-017 墓碑语义） |
| `METHOD_NOT_ALLOWED` | 405 | false | HTTP 方法不支持 |
| `INTERNAL_ERROR` | 500 | false | 未分类内部异常（固定文案，不透出异常原文） |

各实现侧钉死手段（先红后绿，防双轨漂移）：

- java-analysis-worker / security-agent-verifier / ai-audit-worker：本地 `WorkerErrorCode` 镜像枚举 + `WorkerErrorContractTest` 对拍本 schema 与 fixtures；
- go-analysis-worker：`error_contract_test.go` 对拍 schema enum 与 fixtures retryable；
- 平台 `ErrorCode` 枚举新增 `METHOD_NOT_ALLOWED` / `WORKER_RESULT_NOT_READY` / `WORKER_RESULT_EXPIRED` 保持唯一真源同步。

### PHP worker（php-analysis-worker）双承载附录

php-analysis-worker 自 2026-09-12 起**双承载**：CLI（本地进程）与 HTTP（worker-v1 契约）。

**HTTP 模式**（`php -S 0.0.0.0:18087 bin/php-server`，与 CLI 共享同一分析管线）：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/worker/v1/capabilities` | 能力发现（engine=PHP_SAST, language=php, capability `analysis.runs`） |
| POST | `/worker/v1/analysis-runs` | 提交 run；body=平台 `AnalysisRequest` 形态（`artifactPath` 必填，须为 worker 可访问的解压目录）；分析在请求内同步执行，响应 `AnalysisHandle`（终态即时可见） |
| GET | `/worker/v1/analysis-runs/{id}` | 轮询状态（`AnalysisStatus` 形态） |
| GET | `/worker/v1/analysis-runs/{id}/result` | 取终态结果：`{analysisRunId, engine, state, facts}`（facts=php-facts-v1 全量文档）；非 COMPLETED → 409 `WORKER_RESULT_NOT_READY` |
| POST | `/worker/v1/analysis-runs/{id}/cancel` | 幂等取消（RUNNING → CANCELLED） |

错误统一走本文件顶部的 worker-v1 error 契约（VALIDATION_FAILED/NOT_FOUND/METHOD_NOT_ALLOWED/WORKER_RESULT_NOT_READY/INTERNAL_ERROR）；run 记录为文件态（RunStore，runId 白名单 `[A-Za-z0-9._-]` 防路径穿越，1h TTL 机会式清理）。Java 侧 `PhpAnalysisWorkerClient` 以 `analysis.php.worker.http.*` 配置启用 HTTP 形态（优先于 CLI），非 2xx 解析为 `PhpWorkerRemoteException`（携带契约 errorCode）。

**CLI 模式**（`php bin/php-analyze`，本地兜底），对外错误协议为**退出码 + stderr 单行**：

| 退出码 | 语义 | 对应错误码族 | stderr |
|---|---|---|---|
| 0 | 成功（产物 JSON 写入 `--output`） | — | — |
| 1 | 运行期致命失败 | `SCAN_ENGINE_FAILED` 族 | `php-analysis-worker failed: {message}` |
| 2 | 用法/参数错误（参数缺失、路径不存在） | `VALIDATION_FAILED` 族 | usage 或原因文本 |

调用方（`PhpAnalysisWorkerClient`）按退出码非零抛 `IOException`，由 backend 任务失败分类器落库对应 `errorCode`；文件级解析失败不走退出码，以产物 JSON 的 `parseErrors[]` 带内表达。

