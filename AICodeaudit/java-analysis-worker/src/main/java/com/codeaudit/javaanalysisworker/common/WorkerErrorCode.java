package com.codeaudit.javaanalysisworker.common;

/**
 * worker-v1 错误契约镜像枚举（TODO-017）。
 * <p>
 * 本模块为独立 Maven 工程（不在聚合根 reactor 内），无法依赖 {@code backend-common} 的
 * {@code com.codeaudit.common.error.ErrorCode}；wire 值 / HTTP / retryable 语义与其保持一致，
 * 由 {@code WorkerErrorContractTest} 对拍 {@code contracts/worker-v1/schema/error.schema.json}
 * 与 {@code fixtures/error-*.json} 钉死。新增码必须先改平台枚举与契约，再同步此处。
 */
public enum WorkerErrorCode {

    UNAUTHORIZED(401, false, "worker token 校验未通过"),
    VALIDATION_FAILED(400, false, "请求参数校验失败"),
    NOT_FOUND(404, false, "资源不存在"),
    CONFLICT(409, false, "资源状态冲突"),
    SCAN_RESOURCE_BUSY(409, true, "worker 队列已满，请稍后重试"),
    WORKER_RESULT_NOT_READY(409, false, "分析结果尚未就绪"),
    WORKER_RESULT_EXPIRED(410, false, "分析结果已过期并被清理"),
    METHOD_NOT_ALLOWED(405, false, "HTTP 方法不支持"),
    INTERNAL_ERROR(500, false, "worker 内部错误");

    private final int httpStatus;
    private final boolean retryable;
    private final String defaultMessage;

    WorkerErrorCode(int httpStatus, boolean retryable, String defaultMessage) {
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
