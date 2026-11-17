package com.demo.config;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * 鉴权拦截器：会话校验，失败返回 401。
 */
public class AuthInterceptor implements HandlerInterceptor {

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        Object loginUserId = request.getSession().getAttribute("loginUserId");
        if (loginUserId == null) {
            response.setStatus(401);
            return false; // 未登录直接拦截，不 fall-through
        }
        return true;
    }
}
