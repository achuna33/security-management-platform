package com.codeaudit.aiauditworker.config;

import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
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
        if (adminToken.equals(token)) {
            return true;
        }
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"error\":\"unauthorized\"}");
        return false;
    }
}
