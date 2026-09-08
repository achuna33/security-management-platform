package com.codeaudit.verifier.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.servlet.HandlerInterceptor;

@Component
public class WorkerAuthInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(WorkerAuthInterceptor.class);

    @Value("${security-agent-verifier.admin-token:}")
    private String adminToken;

    /** 空 token = 全部端点（含 /status 能力探测）无鉴权放行——启动即告警（本方案 S3-6 / V7） */
    @PostConstruct
    void warnWhenTokenBlank() {
        if (!StringUtils.hasText(adminToken)) {
            log.warn("security-agent-verifier.admin-token 为空：/worker/v1/** 全部端点当前无鉴权放行，"
                    + "请设置 SECURITY_AGENT_VERIFIER_ADMIN_TOKEN（backend 侧已要求启用即必填）");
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
