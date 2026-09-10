package com.audit.filter;

import com.audit.exception.ApiErrorResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;

import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@Component
public class RequestLoggingFilter implements Filter {
    private static final Logger logger = LoggerFactory.getLogger(RequestLoggingFilter.class);
    private static final Set<String> LOGGABLE_HEADERS = new HashSet<>(Arrays.asList(
            "host",
            "user-agent",
            "accept",
            "content-type",
            "content-length",
            "x-request-id"
    ));
    private static final Set<String> SENSITIVE_QUERY_PARAMETERS = new HashSet<>(Arrays.asList(
            "access_token",
            "authorization",
            "api_key",
            "password",
            "refresh_token",
            "secret",
            "signature",
            "token"
    ));

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        // 将ServletRequest和ServletResponse转换为HttpServletRequest和HttpServletResponse
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        // 生成/透传请求ID（TODO-017：优先复用上游 X-Trace-Id，与主平台 TraceIdFilterConfig 口径一致）
        String requestId = resolveRequestId(httpRequest, httpResponse);

        // 记录请求开始时间
        long startTime = System.currentTimeMillis();

        // 记录请求信息
        logRequest(httpRequest, requestId);

        try {
            // 继续处理请求
            chain.doFilter(request, response);
        } finally {
            // 记录响应结束时间
            long endTime = System.currentTimeMillis();
            long executionTime = endTime - startTime;

            // 记录响应信息
            logResponse(httpResponse, requestId, executionTime);
            MDC.remove(ApiErrorResponse.MDC_REQUEST_ID);
        }
    }

    /**
     * 解析请求 ID 并写入 MDC / 响应头：advice（GlobalExceptionHandler）与日志共享同一 id。
     * 兼容读取废弃头 X-Request-Id（与主平台一个版本周期的口径一致）。
     */
    private String resolveRequestId(HttpServletRequest request, HttpServletResponse response) {
        String requestId = trimToNull(request.getHeader(ApiErrorResponse.TRACE_HEADER));
        if (requestId == null) {
            requestId = trimToNull(request.getHeader("X-Request-Id"));
        }
        if (requestId == null) {
            requestId = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        } else {
            requestId = sanitizeForLog(requestId);
        }
        MDC.put(ApiErrorResponse.MDC_REQUEST_ID, requestId);
        request.setAttribute(ApiErrorResponse.MDC_REQUEST_ID, requestId);
        response.setHeader(ApiErrorResponse.TRACE_HEADER, requestId);
        return requestId;
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private void logRequest(HttpServletRequest request, String requestId) {
        StringBuilder requestLog = new StringBuilder();
        requestLog.append("[REQUEST] [")
                .append(requestId)
                .append("] ")
                .append(request.getMethod())
                .append(" ")
                .append(request.getRequestURI());

        // 添加查询参数
        String queryString = request.getQueryString();
        if (queryString != null) {
            requestLog.append("?").append(sanitizeQueryString(queryString));
        }

        // 添加请求头
        requestLog.append(" Headers: {");
        Enumeration<String> headerNames = request.getHeaderNames();
        while (headerNames.hasMoreElements()) {
            String headerName = headerNames.nextElement();
            if (LOGGABLE_HEADERS.contains(headerName.toLowerCase(Locale.ROOT))) {
                if (requestLog.charAt(requestLog.length() - 1) != '{') {
                    requestLog.append(", ");
                }
                requestLog.append(headerName)
                        .append(": ")
                        .append(sanitizeForLog(request.getHeader(headerName)));
            }
        }
        requestLog.append("}");

        // 添加客户端IP
        requestLog.append(" IP: ").append(sanitizeForLog(getClientIp(request)));

        logger.info(requestLog.toString());
    }

    private void logResponse(HttpServletResponse response, String requestId, long executionTime) {
        StringBuilder responseLog = new StringBuilder();
        responseLog.append("[RESPONSE] [")
                .append(requestId)
                .append("] Status: ")
                .append(response.getStatus())
                .append(" Execution Time: ")
                .append(executionTime)
                .append("ms");

        logger.info(responseLog.toString());
    }

    private String getClientIp(HttpServletRequest request) {
        String clientIp = request.getHeader("X-Forwarded-For");
        if (clientIp == null || clientIp.isEmpty() || "unknown".equalsIgnoreCase(clientIp)) {
            clientIp = request.getHeader("Proxy-Client-IP");
        }
        if (clientIp == null || clientIp.isEmpty() || "unknown".equalsIgnoreCase(clientIp)) {
            clientIp = request.getHeader("WL-Proxy-Client-IP");
        }
        if (clientIp == null || clientIp.isEmpty() || "unknown".equalsIgnoreCase(clientIp)) {
            clientIp = request.getRemoteAddr();
        }
        return clientIp;
    }

    private String sanitizeQueryString(String queryString) {
        return Arrays.stream(queryString.split("&"))
                .map(parameter -> {
                    int separator = parameter.indexOf('=');
                    if (separator < 0) {
                        return sanitizeForLog(parameter);
                    }
                    String name = parameter.substring(0, separator);
                    String value = parameter.substring(separator + 1);
                    if (SENSITIVE_QUERY_PARAMETERS.contains(name.toLowerCase(Locale.ROOT))) {
                        value = "[REDACTED]";
                    }
                    return sanitizeForLog(name) + "=" + sanitizeForLog(value);
                })
                .collect(java.util.stream.Collectors.joining("&"));
    }

    private String sanitizeForLog(String value) {
        if (value == null) {
            return "";
        }
        return value.replace('\r', '_').replace('\n', '_');
    }
}
