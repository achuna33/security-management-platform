package com.audit.exception;

/**
 * 漏洞运营子系统 API 错误码（TODO-017 适配层）。
 * <p>
 * 本工程为独立 Maven 仓库（JDK8 / Spring Boot 2.7），无法依赖主平台 {@code backend-common} 的
 * {@code com.codeaudit.common.error.ErrorCode}；wire 值 / HTTP / retryable 语义与其保持一致
 * （见 AICodeaudit/docs/api/errors-and-conventions.md 与 docs/api-error-conventions.md）。
 * 本工程对外失败体统一为 {@code {success:false, errorCode, message, retryable, requestId, details}}；
 * 机器对机器消费方（AICodeaudit VulnOpsApiClient）按 {@code message -> errorCode} 顺序解析。
 * 新增码必须先在主平台枚举登记，再同步此处。
 */
public enum ApiErrorCode {

    VALIDATION_FAILED(400, false, "请求参数校验失败"),
    BAD_REQUEST(400, false, "请求无效"),
    UNAUTHORIZED(401, false, "未认证"),
    FORBIDDEN(403, false, "无权访问该资源"),
    NOT_FOUND(404, false, "资源不存在"),
    CONFLICT(409, false, "资源状态冲突"),
    PAYLOAD_TOO_LARGE(413, false, "上传文件过大"),
    UNSUPPORTED_MEDIA_TYPE(415, false, "请求格式不支持"),
    INTERNAL_ERROR(500, false, "服务器内部错误"),
    SERVICE_UNAVAILABLE(503, true, "依赖服务暂不可用，请稍后重试");

    private final int httpStatus;
    private final boolean retryable;
    private final String defaultMessage;

    ApiErrorCode(int httpStatus, boolean retryable, String defaultMessage) {
        this.httpStatus = httpStatus;
        this.retryable = retryable;
        this.defaultMessage = defaultMessage;
    }

    public int getHttpStatus() {
        return httpStatus;
    }

    public boolean isRetryable() {
        return retryable;
    }

    public String getDefaultMessage() {
        return defaultMessage;
    }

    public String getCode() {
        return name();
    }
}
