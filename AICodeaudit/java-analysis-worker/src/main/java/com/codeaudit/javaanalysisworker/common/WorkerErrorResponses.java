package com.codeaudit.javaanalysisworker.common;

import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * worker-v1 统一失败体工厂（字段与平台 errors-and-conventions.md 同构）。
 * <p>
 * 唯一出口：advice / 鉴权拦截器均经此处组装，禁止再手写 {@code {"error": ...}} 方言。
 */
public final class WorkerErrorResponses {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private WorkerErrorResponses() {
    }

    public static Map<String, Object> of(WorkerErrorCode code, String message) {
        String safeMessage = message != null && !message.trim().isEmpty()
                ? message.trim()
                : code.getDefaultMessage();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", Boolean.FALSE);
        body.put("errorCode", code.getCode());
        body.put("message", safeMessage);
        body.put("retryable", code.isRetryable());
        body.put("requestId", newRequestId());
        return body;
    }

    /** 鉴权拦截器等无 advice 上下文的出口。 */
    public static void write(HttpServletResponse response, WorkerErrorCode code, String message)
            throws IOException {
        response.setStatus(code.getHttpStatus());
        response.setContentType("application/json;charset=UTF-8");
        MAPPER.writeValue(response.getWriter(), of(code, message));
    }

    private static String newRequestId() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    }
}
