package com.codeaudit.aiauditworker.config;

import com.codeaudit.aiauditworker.common.WorkerErrorCode;
import com.codeaudit.aiauditworker.common.WorkerErrorResponses;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.servlet.HandlerInterceptor;

@Component
public class WorkerAuthInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(WorkerAuthInterceptor.class);

    @Value("${ai-audit-worker.admin-token:}")
    private String adminToken;

    @PostConstruct
    void warnWhenTokenBlank() {
        if (!StringUtils.hasText(adminToken)) {
            log.warn("ai-audit-worker.admin-token 为空：/worker/v1/** 全部端点当前无鉴权放行，"
                    + "请设置 AI_AUDIT_WORKER_ADMIN_TOKEN（启用即必填，对齐 verifier 侧策略）");
        }
    }

    @Override
    public boolean preHandle(HttpServletRequest request,
                             HttpServletResponse response,
                             Object handler) throws Exception {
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
