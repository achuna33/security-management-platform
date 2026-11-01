package com.benchmark.massdata;

import org.springframework.web.servlet.HandlerInterceptor;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.List;

public class ApiGuardInterceptor implements HandlerInterceptor {

    private static final List<String> PROTECTED_PREFIXES = java.util.Arrays.asList("/api/");

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        String uri = request.getRequestURI();
        for (String prefix : PROTECTED_PREFIXES) {
            if (uri.startsWith(prefix)) {
                Object principal = request.getSession().getAttribute("principal");
                if (principal == null) {
                    response.sendError(401);
                    return false;
                }
            }
        }
        return true;
    }
}
