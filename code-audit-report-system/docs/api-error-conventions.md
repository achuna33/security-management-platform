# 漏洞运营子系统 API 错误约定（TODO-017 适配层）

> 生效：2026-09-10。本子系统（`backend-java`，JDK8 / Spring Boot 2.7）为独立 Maven 工程，
> 无法依赖主平台 `AICodeaudit/backend-common`；错误协议以**适配层**方式对齐主平台
> [`docs/api/errors-and-conventions.md`](../../AICodeaudit/docs/api/errors-and-conventions.md)。
>
> **待办完成即更新台账（强制）**：相关任务验收通过后必须回写仓库根目录 `TODO.md`；只合代码不回写视为未完成。见 [`CONTRIBUTING.md`](../CONTRIBUTING.md)。

## 统一失败体

所有 JSON API 失败响应统一为（成功响应保持原样，不包信封）：

```json
{
  "success": false,
  "errorCode": "VALIDATION_FAILED",
  "message": "name: 不能为空",
  "retryable": false,
  "requestId": "a1b2c3d4",
  "details": [{ "field": "name", "message": "不能为空" }]
}
```

| 字段 | 说明 |
|------|------|
| `success` | 失败体恒为 `false` |
| `errorCode` | 取自 `com.audit.exception.ApiErrorCode`；wire 与主平台 `ErrorCode` 同名同语义 |
| `message` | 中文文案；未分类 500 输出固定文案，不透出异常原文 |
| `retryable` | 仅 `SERVICE_UNAVAILABLE` 为 `true`（携带 `Retry-After` 响应头） |
| `requestId` | `RequestLoggingFilter` 写入（优先复用上游 `X-Trace-Id`，兼容读废弃头 `X-Request-Id`），与响应头 `X-Trace-Id`、日志同源 |
| `details` | 可选；Bean 校验场景为 `[{field, message}]` |

## 错误码表（与主平台码表对齐）

| `errorCode` | HTTP | retryable | 场景 |
|---|---|---|---|
| `VALIDATION_FAILED` | 400 | false | Bean 校验 / multipart / 参数缺失 / 请求体不可读 |
| `BAD_REQUEST` | 400 | false | 业务参数不合法（IllegalArgumentException） |
| `UNAUTHORIZED` | 401 | false | JWT 无效、集成 token 无效（`SastIntegrationAuthFilter`） |
| `FORBIDDEN` | 403 | false | RBAC 拒绝（`@PreAuthorize`）、注册关闭 |
| `NOT_FOUND` | 404 | false | 资源不存在（含 SAST 集成按 sastSystemId 查询未命中） |
| `CONFLICT` | 409 | false | 乐观锁 / 数据完整性冲突 |
| `PAYLOAD_TOO_LARGE` | 413 | false | 上传超限 |
| `UNSUPPORTED_MEDIA_TYPE` | 415 | false | Content-Type 不支持 / 图片类型拒绝 |
| `INTERNAL_ERROR` | 500 | false | 未分类异常（固定文案） |
| `SERVICE_UNAVAILABLE` | 503 | true | SAST 集成未启用（`Retry-After: 30`） |

**同步规则**：新增码必须先在主平台 `backend-common` `ErrorCode` 登记，再同步 `ApiErrorCode`；
`GlobalExceptionHandlerTest#apiErrorCodeWiresMatchPlatformConventions` 钉住 HTTP/retryable 口径。

## 出口与覆盖面

| 出口 | 说明 |
|------|------|
| `GlobalExceptionHandler`（`@RestControllerAdvice`） | 全部未捕获异常 → 标准体 |
| `SastIntegrationAuthFilter` | 集成端点 401/503 → 标准 JSON（原 `sendError` 纯文本退役） |
| AuthController / VulnerabilityController / RoleController / FileController(JSON 端点) / SastIntegrationController | 手写失败体已收编为 `ApiErrorResponse` |

**有意保留的差异**：

1. 二进制端点（文件下载、附件预览、模板导出）失败仍为空 body 状态码——消费方为浏览器下载/`<img>`，无法解析 JSON；
2. Spring Security 过滤链在业务 Filter 之前产生的 401/403 仍为容器默认形态（无自定义 entry point）；
3. 其余 30+ Controller 的 catch-上抛路径由 advice 统一兜底。

## 消费方

- **本子系统前端**（`frontend/src/services/api.ts`）：解析顺序 纯字符串 → `message` → `error`（旧方言兼容）；
  抛出的 Error 上透传 `errorCode` / `retryable` 供可选机器分支。
- **主平台 AICodeaudit**（`backend-scan-orch` `VulnOpsApiClient.extractErrorMessage`）：
  按 `message` → 旧 `error` 方言（一个兼容周期）→ `errorCode` → statusText 顺序解析
  （`VulnOpsApiClientErrorMessageTest` 钉死）。

## 测试

- `GlobalExceptionHandlerTest`：六字段体 / 异常原文不透出 / 校验 details / 枚举口径。
- `RequestLoggingFilterTest`：`X-Trace-Id` 生成/复用/兼容读 + MDC 清理。
- `SastIntegrationAuthFilterTest`：401 标准体断言。
- `AuthControllerTest`：change-password 失败体标准形态断言。
