package com.codeaudit.javaanalysisworker.config;

import com.codeaudit.javaanalysisworker.common.WorkerErrorCode;
import com.codeaudit.javaanalysisworker.common.WorkerErrorResponses;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.servlet.HandlerInterceptor;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class WorkerAuthInterceptor implements HandlerInterceptor {

    @Value("${java-analysis-worker.admin-token:}")
    private String adminToken;

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (!StringUtils.hasText(adminToken)) {
            return true;
        }
        String token = request.getHeader("X-Worker-Token");
        // 常量时间比较，避免逐字节比较的时序泄露
        byte[] provided = token == null ? new byte[0] : token.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] expected = adminToken.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (java.security.MessageDigest.isEqual(provided, expected)) {
            return true;
        }
        WorkerErrorResponses.write(response, WorkerErrorCode.UNAUTHORIZED, "unauthorized");
        return false;
    }
}
