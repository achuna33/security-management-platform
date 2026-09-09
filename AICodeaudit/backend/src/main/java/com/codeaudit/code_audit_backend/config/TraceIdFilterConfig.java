package com.codeaudit.code_audit_backend.config;

import java.io.IOException;
import java.util.UUID;
import java.util.regex.Pattern;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.slf4j.MDC;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

import com.codeaudit.code_audit_backend.utils.MdcConstants;

/**
 * 链路追踪基线（微服务改造 M0）：为每个入站请求生成/透传 traceId。
 *
 * <p>复用既有 MDC key {@code requestId}（日志 pattern 已打印 %X{requestId}，
 * AsyncConfig 已做异步线程 MDC 传递），响应头 {@code X-Trace-Id} 回传客户端；
 * 下游服务与事件信封透传该值，实现"网关→服务→事件→worker"的日志串联
 * （见总体设计方案 §5.5，轻量追踪，不引入完整 APM）。
 *
 * <p>过渡兼容：仍可读弃用头 {@code X-Request-Id}（与 TraceId 同源 MDC）；
 * 新客户端应只发/只认 {@code X-Trace-Id}。{@code RequestMdcFilter} 已退役。
 */
@Configuration
public class TraceIdFilterConfig {

    public static final String TRACE_HEADER = "X-Trace-Id";

    /** @deprecated 过渡读兼容；Phase 2 后仅保留 Trace 头 */
    @Deprecated
    public static final String LEGACY_REQUEST_ID_HEADER = "X-Request-Id";

    /** 入站 header 白名单字符，防日志注入。 */
    private static final Pattern SAFE_TRACE_ID = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    @Bean
    public FilterRegistrationBean<TraceIdFilter> traceIdFilterRegistration() {
        FilterRegistrationBean<TraceIdFilter> registration = new FilterRegistrationBean<TraceIdFilter>(new TraceIdFilter());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        registration.addUrlPatterns("/*");
        registration.setName("traceIdFilter");
        return registration;
    }

    static class TraceIdFilter extends OncePerRequestFilter {

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                FilterChain filterChain) throws ServletException, IOException {
            String incoming = request.getHeader(TRACE_HEADER);
            if (incoming == null || !SAFE_TRACE_ID.matcher(incoming).matches()) {
                String legacy = request.getHeader(LEGACY_REQUEST_ID_HEADER);
                if (legacy != null && SAFE_TRACE_ID.matcher(legacy).matches()) {
                    incoming = legacy;
                }
            }
            String traceId = incoming != null && SAFE_TRACE_ID.matcher(incoming).matches()
                    ? incoming
                    : UUID.randomUUID().toString().replace("-", "");
            MDC.put(MdcConstants.REQUEST_ID, traceId);
            try {
                response.setHeader(TRACE_HEADER, traceId);
                // 过渡期回写旧头，便于未升级客户端关联
                response.setHeader(LEGACY_REQUEST_ID_HEADER, traceId);
                filterChain.doFilter(request, response);
            } finally {
                MDC.remove(MdcConstants.REQUEST_ID);
            }
        }
    }
}
