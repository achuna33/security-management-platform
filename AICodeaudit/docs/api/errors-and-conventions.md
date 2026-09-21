# 通用约定与错误处理

> 状态：**Phase 0–3 已落地**（`ErrorCode` / `AppException` / `ErrorResponses` + `GlobalExceptionHandler` + Filter/Controller/任务/SSE/前端收敛；Phase 3 于 2026-09-10 下沉 workers / report-system，见文末「Phase 3 落地摘要」）。  
> 错误码真源：`com.codeaudit.common.error.ErrorCode`（[`backend-common`](../../backend-common)）。  
> 与技能引擎 §7.8 对齐：[`skill-engine-model-config-design.md`](../skill-engine-model-config-design.md) §7.6–7.8。  
>
> **Phase 0 落地摘要（2026-09-09）**：`backend-common` 新增 `ErrorCode`/`AppException`/`ErrorResponses`/`MessageSanitizer`；`GlobalExceptionHandler` 输出标准失败体；已删除 `HitDefectAuditIssueCode` 与 `SharedModelConfig.CODE_*`；`AiMemRunAbortedException` 持有 `ErrorCode`；Skill/SSE/`AbstractSseLlmClient` 改用枚举 wire；前端 `api.ts` 抛出 `ApiError`，`license.isLicenseError` 优先读 `errorCode`。  
> **Phase 1/2 落地摘要（2026-09-09）**：`FilterErrorWriter` 统一 License/JWT/CI 失败体；高频 Controller/`FileUploadController` 走 `ErrorResponses`；`AuditTaskProcessor`/`failAuditTask` 落 `errorCode`（脱敏）；hit-defects / stream-chat / RAG / 批量 job / 报告流 SSE 错误事件对齐标准字段；嵌套业务 Map 用 `ErrorResultMaps.markFailed`；HTTP 失败体已去掉过渡字段 `error`（SSE 仍可保留 `error=message` 文案兼容）；`TraceIdFilterConfig` 为唯一 MDC 写入方并兼容读 `X-Request-Id`。  
> **Phase 3 落地摘要（2026-09-10，TODO-017）**：`contracts/worker-v1` 新增 `schema/error.schema.json` + `fixtures/error-*.json`（9 码）+ api.md 错误响应章节；四个 HTTP worker（java-analysis-worker / security-agent-verifier / ai-audit-worker / go-analysis-worker）失败体收敛为标准四+字段形态（`requestId` 现生成，`details` 可选），`{"error":...}` 方言与 Spring 默认 `/error` 体退役，ai-audit-worker result 未就绪从 404 对齐 409；枚举新增 `METHOD_NOT_ALLOWED` / `WORKER_RESULT_NOT_READY` / `WORKER_RESULT_EXPIRED`；php-analysis-worker 退出码语义登记入 worker-v1 api.md；code-audit-report-system（vuln-ops）以独立 `ApiErrorCode` 适配层对齐（wire 同名），advice/Filter/主 Controller 失败体升级，`VulnOpsApiClient` 解析顺序改为 message → 旧 error → errorCode。

---

## HTTP 语义

| 状态码 | 含义 | 典型场景 | retryable 默认 |
|--------|------|----------|----------------|
| 200 | 成功 | 查询、门禁通过 | — |
| 202 | 已接受 | 新建扫描任务（非幂等 replay） | — |
| 400 | 请求无效 | 缺少必填参数、校验失败 | false |
| 401 | 未认证 | 无 Token 或 Token 无效 | false |
| 403 | 无权限 | Scope 不足、RBAC 拒绝、License 未授权 | false |
| 404 | 不存在 | task / project 未找到 | false |
| 408 | 同步等待超时 | AI 记忆 / 审计**同步阻塞**调用超时 | true |
| 409 | 冲突 | 任务未完成即 export、扫描资源繁忙 | false（`SCAN_RESOURCE_BUSY` 例外为 true） |
| 413 | 上传超限 | 上传文件超过大小限制 | false |
| 415 | 格式不支持 | Content-Type 不正确 | false |
| 422 | 业务未通过 | 门禁 evaluate 未通过 | false |
| 429 | 限流 | License 上传限频、模型限流 | true |
| 500 | 服务器错误 | 未处理内部异常 | false |
| 502 | 上游失败 | vuln-ops 同步失败、Dify/工作流执行失败 | true |
| 503 | 依赖不可用 | Neo4j、组件风险服务不可达 | true |
| 504 | 网关超时 | 网关/跨服务同步调用超时（网关直出） | true |

`errorCode` 与 HTTP 状态码解耦：每个枚举常量绑定**默认** HTTP status，具体响应以该绑定为准；`retryable` 列仅为状态码层面的默认倾向，最终以失败体 `retryable` 字段（枚举绑定）为准。

补充口径：

1. **长任务超时不走 HTTP 408/504**：扫描、审计、AI 记忆等长任务的超时以任务终态（`status=failed` + `errorCode`，见「异步任务失败语义」）或 SSE `failed` 事件带内携带；HTTP 408/504 仅用于同步阻塞调用。
2. **429 / 503 响应应携带 `Retry-After` 响应头**（秒）。

> 现状证据：408 / 502 已被本码表 AIMEM / AUDIT 区使用但原 HTTP 表未列；429（`LicenseController.java:56`、`SystemController.java:208`）、502（`integration/vulnops/SystemMappingController.java:67,78,95`、`FindingSyncController.java:36`）、503（`ComponentRiskController.java:50`、`Neo4jController.java:79`）已在代码中使用；408 / 504 作为响应状态码 0 处使用。

---

## 统一失败响应契约

所有失败的 HTTP JSON 与 SSE `failed` 终止事件，统一为下列结构。成功响应**不强制**包一层 `Result<T>`，业务 DTO 保持原样。

```json
{
  "success": false,
  "errorCode": "VALIDATION_FAILED",
  "message": "projectId: 不能为空",
  "retryable": false,
  "requestId": "a1b2c3d4",
  "details": null
}
```

| 字段 | 类型 | 约束 |
|------|------|------|
| `success` | boolean | 失败体恒为 `false` |
| `errorCode` | string | 必须来自唯一枚举 `ErrorCode.getCode()`；机器可判；禁止异常类名或手写魔法串 |
| `message` | string | 面向用户的中文说明；禁止堆栈、密钥、完整 endpoint、ENC、Provider 凭据原文（可执行判定规则见「message 脱敏规则」） |
| `retryable` | boolean | 客户端是否可安全重试（超时/瞬态网络/限流类可为 `true`；配置类错误为 `false`） |
| `requestId` | string | 与日志关联；取自 `MdcUtils.getRequestId()`（MDC key `requestId`） |
| `details` | object \| array \| null | 可选；Bean 校验场景建议 `[{ "field", "message" }, ...]` |

### requestId 与链路口径

- 对外 canonical 请求/响应头为 **`X-Trace-Id`**（`TraceIdFilterConfig`，M0 已交付，带正则校验防注入）；`requestId` 字段与其同源。
- **已收敛**：`RequestMdcFilter` 已退役；`TraceIdFilterConfig` 为唯一 MDC 写入方，仍可读废弃头 `X-Request-Id`（一个版本周期兼容），新客户端应只发/只认 `X-Trace-Id`。
- 异步上下文（任务线程、批量 job、SSE 推送线程）必须经 `MdcUtils.wrap(...)` 传播 requestId（工具已实现，作为约定固化）。

### 过渡期与现状对照（历史；主路径已收敛）

客户端解析优先级仍建议：`message` → `errorCode` → 兼容读旧 `error`。主路径 HTTP/SSE/Filter 已输出标准失败体；偶发残留（非 JSON 空 body、`security-agent-reviewer`、未铺 `@Valid`）不阻塞 Phase 1/2 验收。

---

## 唯一错误码枚举 `ErrorCode`

### 设计规则

1. **唯一真源**：平台对外 / 对日志可判的错误码只允许来自 `enum ErrorCode`（包名 `com.codeaudit.common.error`）。禁止再新增 `XxxErrorCodes` 字符串常量类或第二套错误码枚举。
2. **枚举元数据**：每个常量携带 `httpStatus`、`retryable`、`defaultMessage`；可选 `wireCode`（对外 JSON 字符串，默认等于枚举名）。
3. **命名**：枚举常量名 = `SCREAMING_SNAKE`，建议 `{DOMAIN}_{REASON}`。按注释分区：`COMMON` / `AUTH` / `SCAN` / `SKILL` / `AIMEM` / `AUDIT`。
4. **历史小写 wire**：审计 issue 码历史上为 `no_call_graph` 等小写值；枚举名用 `AUDIT_NO_CALL_GRAPH`，通过 `wireCode` 保持字节级兼容，**不得**擅自改成大写破坏落库/前端判断。
5. **新增流程**：先在枚举加常量 → 同步本码表 → 再在业务中引用。禁止业务侧 `"FOO".equals(code)` 散落魔法串；使用 `ErrorCode.fromCode(String)`。
6. **非错误码**：业务状态（如 finding resolution `code_fixed`）**不**并入本枚举。

### 码表（首批，与枚举落地清单一致）

#### COMMON

| 枚举常量 | wire `errorCode` | HTTP | retryable | 默认 message |
|----------|------------------|------|-----------|--------------|
| `VALIDATION_FAILED` | `VALIDATION_FAILED` | 400 | false | 请求参数校验失败 |
| `BAD_REQUEST` | `BAD_REQUEST` | 400 | false | 请求无效 |
| `UNAUTHORIZED` | `UNAUTHORIZED` | 401 | false | 未认证 |
| `FORBIDDEN` | `FORBIDDEN` | 403 | false | 无权访问该资源 |
| `NOT_FOUND` | `NOT_FOUND` | 404 | false | 资源不存在 |
| `CONFLICT` | `CONFLICT` | 409 | false | 资源状态冲突 |
| `UNPROCESSABLE` | `UNPROCESSABLE` | 422 | false | 业务校验未通过 |
| `PAYLOAD_TOO_LARGE` | `PAYLOAD_TOO_LARGE` | 413 | false | 上传文件过大 |
| `UNSUPPORTED_MEDIA_TYPE` | `UNSUPPORTED_MEDIA_TYPE` | 415 | false | 请求格式不支持 |
| `RATE_LIMITED` | `RATE_LIMITED` | 429 | true | 请求过于频繁，请稍后重试 |
| `METHOD_NOT_ALLOWED` | `METHOD_NOT_ALLOWED` | 405 | false | HTTP 方法不支持 |
| `INTERNAL_ERROR` | `INTERNAL_ERROR` | 500 | false | 服务器内部错误 |
| `BAD_GATEWAY` | `BAD_GATEWAY` | 502 | true | 上游服务调用失败 |
| `SERVICE_UNAVAILABLE` | `SERVICE_UNAVAILABLE` | 503 | true | 依赖服务暂不可用，请稍后重试 |
| `LICENSE_REQUIRED` | `LICENSE_REQUIRED` | 403 | false | 系统未授权，请先上传 license |

#### SCAN

| 枚举常量 | wire `errorCode` | HTTP | retryable | 默认 message |
|----------|------------------|------|-----------|--------------|
| `SCAN_RESOURCE_BUSY` | `SCAN_RESOURCE_BUSY` | 409 | true | 扫描资源繁忙，请稍后重试 |
| `SCAN_CANCELLED` | `SCAN_CANCELLED` | 409 | false | 扫描已取消 |
| `ARTIFACT_LIMIT_EXCEEDED` | `ARTIFACT_LIMIT_EXCEEDED` | 400 | false | 制品超出允许限制 |
| `SCAN_ENGINE_FAILED` | `SCAN_ENGINE_FAILED` | 500 | true | 扫描引擎执行失败 |
| `SCAN_NEO4J_AUTH_FAILED` | `SCAN_NEO4J_AUTH_FAILED` | 503 | false | 图数据库认证失败，请检查配置 |
| `SCAN_MEMORY_LIMIT_EXCEEDED` | `SCAN_MEMORY_LIMIT_EXCEEDED` | 500 | false | 扫描超出内存限制 |
| `FILE_INTEGRITY_MISMATCH` | `FILE_INTEGRITY_MISMATCH` | 400 | false | 制品完整性校验失败 |
| `UPLOAD_FAILED` | `UPLOAD_FAILED` | 500 | false | 文件上传失败 |

> 任务/上传失败码语义取自 `AuditTaskProcessor.java:259-314` 失败分类器与 `backend-scan-orch` `FileUploadController`；常量名落地时可调，语义先定。

#### WORKER（worker-v1 错误契约，Phase 3 新增）

> worker 侧复用 COMMON / SCAN 既有码（`UNAUTHORIZED` / `VALIDATION_FAILED` / `NOT_FOUND` / `CONFLICT` / `SCAN_RESOURCE_BUSY` / `INTERNAL_ERROR`）+ 下表两个专属码。
> 值域与语义以 [`contracts/worker-v1/schema/error.schema.json`](../../contracts/worker-v1/schema/error.schema.json) 为准（各语言实现对拍钉死）；php CLI worker 以退出码承载（0 成功 / 1 `SCAN_ENGINE_FAILED` 族 / 2 `VALIDATION_FAILED` 族）。

| 枚举常量 | wire `errorCode` | HTTP | retryable | 默认 message |
|----------|------------------|------|-----------|--------------|
| `WORKER_RESULT_NOT_READY` | `WORKER_RESULT_NOT_READY` | 409 | false | 分析结果尚未就绪 |
| `WORKER_RESULT_EXPIRED` | `WORKER_RESULT_EXPIRED` | 410 | false | 分析结果已过期并被清理 |

#### SKILL（承接 §7.6）

| 枚举常量 | wire `errorCode` | HTTP | retryable | 默认 message |
|----------|------------------|------|-----------|--------------|
| `ENGINE_NOT_CONFIGURED` | `ENGINE_NOT_CONFIGURED` | 400 | false | 技能引擎未就绪，请先完成模型配置 |
| `SHARED_PROVIDER_UNSUPPORTED` | `SHARED_PROVIDER_UNSUPPORTED` | 400 | false | 共享模型 Provider 无法映射到支持的协议 |
| `SHARED_ENDPOINT_MISSING` | `SHARED_ENDPOINT_MISSING` | 400 | false | 共享模型 endpoint 未配置 |
| `SHARED_KEY_MISSING` | `SHARED_KEY_MISSING` | 400 | false | 共享模型 API Key 未配置 |
| `SHARED_KEY_DECRYPT_FAILED` | `SHARED_KEY_DECRYPT_FAILED` | 400 | false | 共享模型凭据已失效，请重新保存 API Key |
| `ENGINE_MODEL_UNRESOLVED` | `ENGINE_MODEL_UNRESOLVED` | 400 | false | 无法解析生效模型名 |
| `SNAPSHOT_PROVIDER_MISMATCH` | `SNAPSHOT_PROVIDER_MISMATCH` | 400 | false | 批次模型 Provider 与共享配置不一致 |
| `SHARED_MODEL_PROVIDER_UNRESOLVED` | `SHARED_MODEL_PROVIDER_UNRESOLVED` | 400 | false | 无法可靠绑定共享 Provider 或 endpoint |
| `DEDICATED_CONFIG_INCOMPLETE` | `DEDICATED_CONFIG_INCOMPLETE` | 400 | false | 独立技能引擎配置不完整 |
| `AUDIT_CONTEXT_INCOMPLETE` | `AUDIT_CONTEXT_INCOMPLETE` | 400 | false | 审计上下文不完整，请使用 FULL_ONCE 重建 |

#### SKILL · LLM 传输（收编 `AbstractSseLlmClient` 即兴拼码，wire 字节级保持）

> 这些码现由 `AbstractSseLlmClient.java:99-190` 运行时拼接并经 SSE `failed` 事件透出；`SseHitDefectAuditProgressReporter.isRetryableErrorCode:194-213` 与前端正按这些字符串判断可重试，**枚举化时 `wireCode` 必须保持字节级不变**。retryable 取值与 `isRetryableErrorCode` 现行为一致。

| 枚举常量 | wire `errorCode` | HTTP | retryable | 默认 message |
|----------|------------------|------|-----------|--------------|
| `LLM_QUOTA_EXHAUSTED` | `QUOTA_EXHAUSTED` | 502 | false | 模型供应商额度或余额不足 |
| `LLM_STREAM_ERROR` | `STREAM_ERROR` | 502 | false | 模型流式响应中断 |
| `LLM_TRANSIENT` | `TRANSIENT` | 502 | true | 模型瞬态错误，可重试 |
| `LLM_ENGINE_ERROR` | `ENGINE_ERROR` | 502 | false | 模型引擎执行失败 |
| `LLM_TIMEOUT` | `TIMEOUT` | 408 | true | 模型请求超时 |

- **HTTP 状态透传族**：上游返回非 2xx 时现有代码拼 `"HTTP_" + status`（如 `HTTP_429`、`HTTP_502`）。**不逐个枚举**：枚举侧提供 `fromHttpStatus(int)` 透传工厂，wire 保持 `HTTP_###` 形态；可重试判定沿用现行为（408/425/429/502/503/504 → true）。
- 本区 HTTP 列为建议默认；多数路径经 SSE `failed` / 任务带内携带（同 AUDIT 区口径）。

#### AIMEM

| 枚举常量 | wire `errorCode` | HTTP | retryable | 默认 message |
|----------|------------------|------|-----------|--------------|
| `AI_MEM_CANCELLED` | `AI_MEM_CANCELLED` | 409 | false | AI 记忆运行已取消 |
| `AI_MEM_RUN_TIMEOUT` | `AI_MEM_RUN_TIMEOUT` | 408 | true | AI 记忆运行超时 |
| `AI_MEM_TOKEN_BUDGET_EXCEEDED` | `AI_MEM_TOKEN_BUDGET_EXCEEDED` | 400 | false | AI 记忆 token 预算已用尽 |

#### AUDIT（历史 wire 为小写，枚举名大写）

| 枚举常量 | wire `errorCode` | HTTP | retryable | 默认 message |
|----------|------------------|------|-----------|--------------|
| `AUDIT_NO_CALL_GRAPH` | `no_call_graph` | 400 | false | 缺少调用图，无法审计 |
| `AUDIT_NO_FRAMES` | `no_frames` | 400 | false | 缺少调用帧，无法审计 |
| `AUDIT_CANCELLED` | `cancelled` | 409 | false | 审计已取消 |
| `AUDIT_TIMEOUT` | `timeout` | 408 | true | 审计超时 |
| `AUDIT_WORKFLOW_FAILED` | `workflow_failed` | 502 | true | 工作流执行失败 |
| `AUDIT_MODEL_EMPTY_RESPONSE` | `model_empty_response` | 502 | false | 模型返回内容为空 |
| `AUDIT_MODEL_REQUEST_FAILED` | `model_request_failed` | 502 | true | 模型请求失败 |
| `AUDIT_MAX_ITERATIONS_EXHAUSTED` | `max_iterations_exhausted` | 400 | false | 已达最大迭代次数 |
| `AUDIT_PERSIST_FAILED` | `persist_failed` | 500 | false | 审计结果落库失败 |
| `AUDIT_INTERRUPTED` | `interrupted` | 409 | false | 审计被中断 |

> HTTP 列对 AUDIT / AIMEM 为**建议默认**；若某路径以业务结果对象（非 HTTP 失败体）携带 issue code，仍必须使用同一 `wire` 字符串，不得另造一套。

### 存量字符串源收编清单（代码阶段）

| 现有位置 | 动作 |
|----------|------|
| `SharedModelConfig.CODE_*` | 删除常量；改为 `ErrorCode` |
| `AiMemRunAbortedException.CODE_*` | 改为持有 `ErrorCode`（已带 code 字段，最接近 `AppException` 的现存形态） |
| `HitDefectAuditIssueCode` | 整类删除，迁入上表 AUDIT 区 |
| Controller / SSE 手写 `"SHARED_..."` | 改为 `ErrorCode.xxx.getCode()` |
| `SkillEngineInvoker.java:96,202,271` / `SkillEngineController.java:111` 字面量 `"ENGINE_NOT_CONFIGURED"` | 改为 `ErrorCode.ENGINE_NOT_CONFIGURED` |
| `AbstractSseLlmClient.java:99,101,144,148,190` 即兴拼码（`QUOTA_EXHAUSTED` / `HTTP_` + status / `TRANSIENT` / `STREAM_ERROR` / `ENGINE_ERROR` / `TIMEOUT`） | 迁入上表 LLM 传输区 + `fromHttpStatus` 工厂，wire 保持不变 |
| `LicenseController.java:56` 手写 `"RATE_LIMITED"`（429） | 改为 `ErrorCode.RATE_LIMITED` |
| `ScanTaskController.java:61` `serverError("创建扫描任务失败: " + ex.getMessage())` 拼异常原文 | 改抛 `AppException` / advice 兜底，message 过脱敏 |
| backend-scan-orch `FileUploadController.java:184-290` 手写 `{error,message}`、`integrityError` 及 :385,606 纯字符串 body（该模块无 advice） | 对齐标准失败体（见「跨服务/跨进程错误传播」），禁止纯字符串错误 body |
| `integration/vulnops/SystemMappingController.errorBody` 单字段 `{error}` | 对齐标准失败体（`BAD_GATEWAY` 等） |
| 类型化异常家族：`ScanResourceBusyException`、`ArtifactScanLimitExceededException`、`ScanCancelledException`、`GateEvaluationException`、`VulnerabilityExportException`、`CallGraphFileSaveException` | 改继承 `AppException` 持有 `ErrorCode`，或 advice 按类型映射 |

---

## 异常与处理约定（实现指引）

| 层级 | 约定 |
|------|------|
| Service | 业务失败抛 `AppException(ErrorCode)` 或带覆盖 message；禁止用裸 `IllegalArgumentException` / `IllegalStateException` 表达新业务语义（过渡期 advice 仍映射到 `BAD_REQUEST` / `CONFLICT`） |
| Controller | 禁止 `try/catch` 后手写 `{ success: false, message }`；上抛或抛 `AppException` |
| Filter | 401/403/License 写出标准失败体（现状：JWT / CI Filter 空 body 401/403，`JwtAuthenticationFilter.java:69-104`、`CiTokenAuthenticationFilter.java:45-52`；License Filter 四字段体，`LicenseEnforcementFilter.java:82-95`） |
| `GlobalExceptionHandler` | `AppException` → `ErrorResponse`；校验异常 → `VALIDATION_FAILED`；catch-all → `INTERNAL_ERROR`（响应不回传异常原文） |
| 任务线程 / 异步 job | 失败终态化时必须落 `errorCode` + 脱敏 message（见「异步任务失败语义」）；日志携带 requestId（`MdcUtils.wrap` 传播） |
| SSE | `failed` / `error` 事件字段与 HTTP 失败体同构（见「SSE 错误事件全景」） |

> **Bean Validation 前置缺口**：现状 `@Valid` / `@Validated` 在 `backend` / `backend-scan-orch` 为 0 处，`backend/pom.xml` 无 validation 依赖，advice 的 `MethodArgumentNotValidException` handler 是死代码。Phase 0 需引入 `spring-boot-starter-validation` 并在高频写接口补 `@Valid`，否则失败体 `details` 字段（字段级校验明细）无从产出。

---

## message 脱敏规则（可执行）

`message` 约束"禁止堆栈、密钥、endpoint"落为黑名单模式清单，命中任意一项即不得出现在对外 `message`（HTTP 失败体、任务 `errorMessage`、SSE 错误事件）中——原文只进服务端日志：

| 模式 | 拦截内容 |
|------|----------|
| `ENC(` | Jasypt 密文 |
| `sk-`、`api[_-]?key`、`Bearer `（不区分大小写） | Provider / API 凭据 |
| `https?://`（非对外帮助文档域名） | endpoint 泄露 |
| `/Users/`、`/home/`、`/opt/`、`C:\` 等绝对路径 | 服务器路径 |
| 行首 `\tat ` / ` at ` 堆栈帧 | 异常堆栈 |
| `SELECT ` / `UPDATE ` / `INSERT ` SQL 语句片段 | SQL 信息 |

实施出口共三处，统一在出口过滤（命中即替换为对应 `ErrorCode.defaultMessage`）：

1. `ErrorResponse` / `ErrorResponses` 工厂（HTTP 失败体唯一出口）；
2. `failAuditTask` 等**任务失败落库前**（`errorMessage` 字段）；
3. SSE `failedEventData` / `error` 事件组装出口。

各出口配探针单测（含真实密文 / 路径 / 堆栈样本，验证被替换）。

> Phase 1 已收编主要直出路径（`AuditTaskProcessor` 分类落码、`AIAuditController` SSE、Filter/License）。仍可能残留：个别非 JSON 接口空 body、子系统 `security-agent-reviewer`、以及 Bean Validation 尚未铺开（见落地阶段）。

---

## 异步任务失败语义

长任务（扫描 / 审计 / AI 记忆 / 批量 job）的失败**不走同步 HTTP 失败体**，以任务终态携带；契约如下：

1. 任务实体失败必须落两个字段：`errorCode`（本码表）+ 脱敏 `message`；progress / 详情 DTO 同步携带，供前端机器分支与文案展示。
2. `errorMessage` 落库前必须过「message 脱敏规则」；分类器能识别的失败优先用分类固定文案 + 错误码，仅真正未分类的兜底用脱敏后的原文。
3. `AuditTaskProcessor.java:259-314` 失败分类器逐条对应 SCAN 区错误码（Neo4j 认证失败 → `SCAN_NEO4J_AUTH_FAILED`、内存限制 → `SCAN_MEMORY_LIMIT_EXCEEDED`、制品限制 → `ARTIFACT_LIMIT_EXCEEDED`、模型不可重试失败 → SKILL/AUDIT 区对应码、其余可重试失败 → `SCAN_ENGINE_FAILED`）。
4. 前端文本启发式**退役条件** = 任务失败码上线。现状 `frontend/src/utils/scanTaskProgress.ts:260-277` `formatScanErrorMessage` 靠正则匹配"余额不足 / insufficient_quota / quota"映射文案，正是缺少 errorCode 的补偿机制。

> 任务失败已落 `errorCode` + 脱敏 `message`（`AuditTask` / `failAuditTask`）；进度 DTO 同步携带。批量系统扫描 / 安全 Agent 等旁路可继续按本契约补齐，不阻塞 Phase 1/2 主线。

---

## SSE 错误事件全景

层表约定"SSE 与 HTTP 失败体同构"。主链路已对齐；SSE 可额外保留 `error=message`（人类文案兼容，**不等于**已删除的 HTTP 过渡字段 `error=errorCode`）。

| SSE 链路 | 状态 |
|----------|------|
| hit-defects `failed`（`SseHitDefectAuditProgressReporter.failedEventData`） | 已对齐（范本） |
| hit-defects `onError` | 已对齐（`ErrorResponses` + `error=message`） |
| stream-chat / chat `error`（`AIAuditController`） | 已对齐 |
| RAG 知识库流（`RagKnowledgeBaseService.sseErrorEvent`） | 已对齐（标准字段 + `phase` / `recoverable` 等域字段） |
| 批量审计 job（`AiAuditBatchJobService`） | 已对齐 |
| 审计报告流（`AuditReportService`） | 已对齐 |
| hit-defects `skipped` | 仍以 `reason` 为主；可选 `errorCode` 可后续补 |

语义区分（写入前端约定）：

- **事件级失败**（named `error` / `failed` 事件）：流仍打开，事件携带统一失败体字段；`failed` 为终止事件（该单元结束），`error` 可非终止（流继续）。
- **连接级失败**（前端 `onerror`）：协议层无法携带字段；前端以固定文案提示（"SSE 连接中断，请稍后重试"），EventSource `CONNECTING` 状态（浏览器自动重连）容忍静默。业务语义上连接级失败**不承载**错误码。

落地时同步 `contracts/ai-audit-v1` 的 SSE schema（`sse-hit-defects-*` / `sse-stream-chat-*`）。

---

## 前端消费契约与过渡字段删除时序

前端对齐约定：

1. **单一解析函数**：`parseApiErrorBody`（`utils/api.ts`）按 1.`message` → 2.`errorCode` → 3.`error`（兼容旧 body）解析；`axiosAuth` 与 fetch wrapper 共用。
2. **401/403/license**：`isLicenseError` 优先 `errorCode`，兼容旧字段 `error`；`licenseGuard` / `axiosAuth` 与之对齐。
3. **HTTP 过渡字段 `error=errorCode` 已删除**（Phase 2）；客户端不得再依赖失败体上的同码 `error` 字段做机器分支。SSE 上的 `error` 若存在，含义为人类文案（与 `message` 同值）。
4. **`retryable=true` 的 UI 行为**：读操作可自动退避重试（有限次数）；写操作提示手动重试，不自动重发非幂等请求。
5. **错误展示规范**：机器可判场景统一 `[errorCode] message` 前缀（RAG 流、`SkillEngineSettings`、`AiAuditLogsPanel` 已有先例）。
6. **非目标**：现存大量 `message.error` 调用点本期不动，仅约束新增代码走统一解析。

---

## 跨服务/跨进程错误传播（契约先行，实施随 M1/M2/M3）

M1 正在把 scan-orchestrator 拆为独立进程（nginx `/api/scan/` 切流），错误契约必须先于切流定形：

1. **拆出进程复用同一失败体**：`backend-common` 提供 `ErrorResponse` 工厂与 advice 供 `backend` / `backend-scan-orch` 共同装配；**禁止**拆出服务自带错误体方言或纯字符串错误 body（现状违规：`FileUploadController.java:385,606`；该模块现无 advice）。M1 切流前完成收编。
2. **contracts/ 各 api.md 补"错误响应"章节**：~~`worker-v1`（现完全无错误定义；含 409 冲突 / 410 结果过期 / 405）~~ **已落地（2026-09-10，TODO-017）**——worker-v1 api.md 错误响应章节 + `schema/error.schema.json` + `fixtures/error-*.json`，四个 HTTP worker 实现已对齐（本地镜像枚举/`writeError` 单点 + 各端契约对拍测试钉死 wire/retryable；php CLI 退出码语义同章登记）。`finding-registry-v1`（含 422 gate 语义）、`ai-audit-v1` REST 端点错误章节仍待补（值域直接引用本码表子集）。
3. **`evt.scan.completed` 的 FAILED / PARTIAL 载荷补可选 `errorCode` / `errorMessage` 字段**：schema 已 `additionalProperties:true`，属兼容新增。现状失败路径不发布事件（`ScanPipelineWorker.java:385-390` 仅以 COMPLETED 发布），FAILED/PARTIAL 只是 schema 预留枚举——先在 schema 定形，发布行为随消费切换落地。
4. **网关 502 直出兜底**：nginx 切流期间上游不可用时网关无法产生标准失败体——前端对 502/503/504 统一按"上游暂不可用，请稍后重试"处理（`retryable` 口径同 HTTP 表）；长期可在网关层配自定义错误页返回同构 JSON。
5. **与微服务总体方案对齐**：事件重试上限 / DLQ / 对账见《微服务改造总体设计方案》§5.7；跨服务容错矩阵（超时 / 重试 / 熔断 / 降级）见 §5.8，其中 `degraded=AI_UNAVAILABLE`、`FAILED_RETRYABLE` 等运行时状态与本枚举**同源**（同一 `ErrorCode` 或维护明确映射表，禁止第三套体系）。服务间内部调用（`X-Internal-Token`）401/403 复用同一失败体。
6. **report-system（vuln-ops）适配层（2026-09-10 落地）**：子系统为独立 Maven 工程（JDK8 / SB 2.7），以本地 `com.audit.exception.ApiErrorCode` 承载同一 wire 词汇（禁止第三套语义，新增码必须先在本枚举登记再同步），失败体经 `ApiErrorResponse` 工厂输出六字段同构形态；`RequestLoggingFilter` 建立 `X-Trace-Id`（MDC `requestId`）链路。机器对机器边界（`/api/integrations/sast/**`）失败体已标准化，本平台侧 `VulnOpsApiClient.extractErrorMessage` 按 message → 旧 `error` 方言 → errorCode 顺序解析。详见 [`code-audit-report-system/docs/api-error-conventions.md`](../../../code-audit-report-system/docs/api-error-conventions.md)。

---

## 治理与防回归

沿用仓库既有契约治理手段（golden fixtures + 对拍测试 + ArchUnit + feature-flags 台账）：

1. **ArchUnit 规则**：`..controller..` 包禁止手写失败响应体（new Map + `put("success", ...)` 模式）；禁止 catch 后将 `ex.getMessage()` 拼入响应/落库 message。
2. **失败体 golden fixtures + 对拍测试**：仿 `AiAuditV1ContractConformanceTest` 模式，在 contracts 下沉淀 error-body schema + 正反 fixtures（负向探针验证可拦截非法 `errorCode`、缺 `success`、message 带敏感串等漂移）。
3. **错误码新增流程入 CI/台账**：先枚举 → 同步本码表 → 再引用；可加一致性检查（枚举常量数 == 码表行数），新码走 TODO.md 台账登记。**待办完成即更新台账（强制）**：验收通过后必须回写仓库根目录 `TODO.md`（改状态、写验证结果、追加提交记录）；只合代码不回写视为未完成。

---

## 分页

当前多数列表接口 **未统一分页**，返回全量数组。  
后续引入分页时将采用 `page` + `size` 查询参数（OpenAPI Phase D2）。

## 幂等

扫描任务幂等键：`{projectId}:{revision}:{engine}`

| 场景 | HTTP | Header |
|------|------|--------|
| 命中已有 success/pending/running 任务 | 200 | `X-Task-Replayed: true` |
| 新建任务 | 202 | — |

## Deprecated API

**CI 集成禁止使用以下接口：**

| 方法 | 路径 | 替代方案 | 原因 |
|------|------|----------|------|
| POST | `/api/sast-rules/auto-audit` | `POST /api/scan-tasks` | 同步阻塞 HTTP |
| GET | `/api/neo4j/save-method-call-graph` | `POST /api/scan-tasks`（内置引擎自动解析） | 与流水线重复 |
| GET | `/api/sast-rules/codeql-progress` | `GET /api/audit-tasks/{id}/progress` | 旧进度模型 |

Deprecated 响应可能包含：

```json
{
  "deprecation": "请改用 POST /api/scan-tasks",
  ...
}
```

HTTP Header：`Link: </api/scan-tasks>; rel="successor-version"`

## 内容类型

| 场景 | Content-Type |
|------|--------------|
| JSON 请求/响应 | `application/json` |
| 文件上传 | `multipart/form-data` |
| CSV 导出 | `text/csv` |
| SARIF 导出 | `application/sarif+json` |

## 时间与时区

- API 返回 `LocalDateTime` / ISO-8601 字符串
- 客户端应统一按 UTC 或带时区解析

## 文件上传限制

- 制品格式：`.zip` · `.jar`
- 完整性：可选 `contentSha256` 校验（SHA-256 hex）；校验失败 → `FILE_INTEGRITY_MISMATCH`
- 具体大小限制见部署配置（`uploadFilePath`）；超限 → `PAYLOAD_TOO_LARGE`

---

## 落地阶段（文档对照）

| 阶段 | 内容 | 文档状态 |
|------|------|----------|
| Phase 0 | `ErrorCode` + `AppException` + `ErrorResponse`（**含 message 脱敏出口**）；升级 advice；Skill/SSE 共用工厂；收编字符串码 | **已落地（2026-09-09）**；validation starter / `@Valid` 补点仍可作为后续加固 |
| Phase 1 | 高频 Controller / Auth·License Filter 收敛；任务失败落 `errorCode`；SSE 错误事件全景对齐；前端解析收敛；**backend-scan-orch 复用 ErrorResponse 工厂（M1 切流前）** | **已落地（2026-09-09）** |
| Phase 2 | 清扫手写失败 Map（主路径）；删过渡字段 `error`；移除 `RequestMdcFilter`；`ErrorResultMaps` 嵌套失败体 | **已落地（2026-09-09）** |
| Phase 3 | worker-v1 错误契约 + 四个 HTTP worker 失败体收敛（含 ai-audit 404→409 对齐、php 退出码登记）；report-system 适配层（`ApiErrorCode` + advice + Filter + 主 Controller 收编 + 调用方解析同步） | **已落地（2026-09-10，TODO-017）**；`finding-registry-v1` / `ai-audit-v1` api.md 错误章节待补 |

## 非目标（明确不做）

- 不引入 i18n：中文 `defaultMessage` 即契约文案。
- ~~不动 code-audit-report-system 子系统：Phase 3 另立项~~ → 已由 TODO-017 适配层落地（见「跨服务/跨进程错误传播」第 6 条）。
- 业务状态值（finding resolution 等）不并入错误码枚举。

## 相关文档

- [skill-engine-model-config-design.md](../skill-engine-model-config-design.md) §7.6 错误码、§7.8 错误响应契约
- [微服务改造总体设计方案](../../../docs/微服务改造总体设计方案.md) §5.1 服务间通信、§5.7 事件可靠性/死信/对账、§5.8 跨服务调用容错矩阵
- [contracts/feature-flags.md](../../contracts/feature-flags.md) 事件双写灰度开关台账（旁路吞异常口径）
- [api/README.md](./README.md) API 文档入口
- [ci-api-reference.md](./ci-api-reference.md) CI 接口说明（具体端点错误码以本码表 + 各接口小节为准）
