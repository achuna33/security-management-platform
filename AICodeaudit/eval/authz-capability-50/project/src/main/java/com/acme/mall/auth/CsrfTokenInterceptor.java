package com.acme.mall.auth;

import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

/**
 * 网页会话的表单令牌校验：会话型写操作须携带 X-Mall-Csrf 请求头。
 * 令牌（Bearer）调用的接口不依赖 Cookie，无需表单令牌。
 */
@Component
public class CsrfTokenInterceptor implements HandlerInterceptor {

    public static final String SESSION_CSRF_KEY = "mall.csrf";
    public static final String CSRF_HEADER = "X-Mall-Csrf";

    private static final List<String> MUTATING_METHODS = Arrays.asList("POST", "PUT", "DELETE", "PATCH");

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        try {
            if (!MUTATING_METHODS.contains(request.getMethod().toUpperCase())) {
                return true;
            }
            CurrentUser user = (CurrentUser) request.getAttribute(LoginTokenInterceptor.ATTR_IDENTITY);
            if (user == null || user.isFromToken()) {
                return true;
            }
            HttpSession session = request.getSession();
            Object cached = session.getAttribute(SESSION_CSRF_KEY);
            String expected = cached == null ? null : cached.toString();
            if (expected == null || expected.isEmpty()) {
                expected = UUID.randomUUID().toString().replace("-", "");
                session.setAttribute(SESSION_CSRF_KEY, expected);
            }
            String provided = request.getHeader(CSRF_HEADER);
            if (!expected.equals(provided)) {
                throw new BizException(ErrorCode.NO_PERMISSION, "表单令牌缺失或不匹配");
            }
            return true;
        } catch (BizException ex) {
            return InterceptorSupport.writeBizError(response, ex);
        }
    }
}
