package com.audit.exception;

import org.slf4j.MDC;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * 子系统统一失败体工厂（TODO-017 适配层，唯一出口）。
 * <p>
 * 字段与主平台 errors-and-conventions.md 失败契约同构：
 * success / errorCode / message / retryable / requestId / details。
 * requestId 取 {@code RequestLoggingFilter} 写入的 MDC（{@value #MDC_REQUEST_ID}），
 * 缺失时现生成短 id（仍回写响应头由调用方对账）。
 */
public final class ApiErrorResponse {

    /** MDC key，与 RequestLoggingFilter 约定一致。 */
    public static final String MDC_REQUEST_ID = "requestId";
    /** 对外响应/请求头（与主平台 TraceIdFilterConfig 口径一致）。 */
    public static final String TRACE_HEADER = "X-Trace-Id";

    private ApiErrorResponse() {
    }

    public static Map<String, Object> of(ApiErrorCode code, String message) {
        return of(code, message, null);
    }

    public static Map<String, Object> of(ApiErrorCode code, String message, Object details) {
        if (code == null) {
            code = ApiErrorCode.INTERNAL_ERROR;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", Boolean.FALSE);
        body.put("errorCode", code.getCode());
        body.put("message", message != null && !message.trim().isEmpty()
                ? message.trim() : code.getDefaultMessage());
        body.put("retryable", code.isRetryable());
        body.put("requestId", currentRequestId());
        body.put("details", details);
        return body;
    }

    public static String currentRequestId() {
        String id = MDC.get(MDC_REQUEST_ID);
        if (id != null && !id.trim().isEmpty()) {
            return id;
        }
        return UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    }
}
