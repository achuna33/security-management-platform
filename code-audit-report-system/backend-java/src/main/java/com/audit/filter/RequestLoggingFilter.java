package com.audit.filter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Enumeration;
import java.util.UUID;

@Component
public class RequestLoggingFilter implements Filter {
    private static final Logger logger = LoggerFactory.getLogger(RequestLoggingFilter.class);

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        // 将ServletRequest和ServletResponse转换为HttpServletRequest和HttpServletResponse
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        // 生成请求ID
        String requestId = UUID.randomUUID().toString();
        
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
        }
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
            requestLog.append("?").append(queryString);
        }

        // 添加请求头
        requestLog.append(" Headers: {");
        Enumeration<String> headerNames = request.getHeaderNames();
        while (headerNames.hasMoreElements()) {
            String headerName = headerNames.nextElement();
            String headerValue = request.getHeader(headerName);
            requestLog.append(headerName).append(": ").append(headerValue);
            if (headerNames.hasMoreElements()) {
                requestLog.append(", ");
            }
        }
        requestLog.append("}");

        // 添加客户端IP
        requestLog.append(" IP: ").append(getClientIp(request));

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
}