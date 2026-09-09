package com.codeaudit.code_audit_backend.security;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.http.MediaType;

import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Filter 层写出统一失败体（errors-and-conventions）。
 */
final class FilterErrorWriter {

    private FilterErrorWriter() {
    }

    static void write(HttpServletResponse response, ErrorCode errorCode) throws IOException {
        write(response, errorCode, null, null);
    }

    static void write(HttpServletResponse response, ErrorCode errorCode, String message) throws IOException {
        write(response, errorCode, message, null);
    }

    static void write(HttpServletResponse response, ErrorCode errorCode, String message, Object details)
            throws IOException {
        Map<String, Object> body = ErrorResponses.toHttpBody(errorCode, message, details);
        response.setStatus(errorCode.getHttpStatus());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(JSON.toJSONString(body));
    }
}
