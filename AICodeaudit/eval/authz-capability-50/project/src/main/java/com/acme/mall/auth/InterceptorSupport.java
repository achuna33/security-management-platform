package com.acme.mall.auth;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * 拦截器公共支撑：业务异常写回统一响应体、原始请求路径提取。
 */
public final class InterceptorSupport {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private InterceptorSupport() {
    }

    /**
     * 请求进入业务处理器前的原始路径（未做 URL 解码，保持网关转发原样）。
     */
    public static String rawPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String contextPath = request.getContextPath();
        if (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath)) {
            return uri.substring(contextPath.length());
        }
        return uri;
    }

    /**
     * 拦截器阶段抛出的业务异常不会被全局异常处理器捕获，这里手动写回统一响应体。
     */
    public static boolean writeBizError(HttpServletResponse response, BizException ex) {
        try {
            response.setStatus(HttpServletResponse.SC_OK);
            response.setContentType("application/json;charset=UTF-8");
            MAPPER.writeValue(response.getWriter(), ApiResponse.fail(ex.getErrorCode(), ex.getMessage()));
            return false;
        } catch (IOException ioEx) {
            return false;
        }
    }
}
