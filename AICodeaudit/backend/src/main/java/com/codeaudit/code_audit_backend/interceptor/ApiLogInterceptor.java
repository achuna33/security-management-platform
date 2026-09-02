package com.codeaudit.code_audit_backend.interceptor;

import com.codeaudit.code_audit_backend.utils.ClientIpUtils;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.code_audit_backend.utils.SensitiveLogUtils;
import org.slf4j.Logger;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;

/**
 * API日志拦截器，用于记录API访问日志
 */
@Component
public class ApiLogInterceptor implements HandlerInterceptor {

    private static final Logger logger = LogUtils.getLogger(ApiLogInterceptor.class);
    private static final String REQUEST_START_TIME = "REQUEST_START_TIME";

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        // 记录请求开始时间
        request.setAttribute(REQUEST_START_TIME, System.currentTimeMillis());
        
        // 记录请求参数
        String method = request.getMethod();
        String path = request.getRequestURI();
        String ip = ClientIpUtils.getClientIp(request);
        
        // 打印请求信息
        Map<String, String> params = SensitiveLogUtils.sanitizeParams(getRequestParams(request));
        logger.debug("[REQUEST] Method: {} | Path: {} | IP: {} | Params: {}",
                method, path, ip, params);
        
        return true;
    }

    @Override
    public void postHandle(HttpServletRequest request, HttpServletResponse response, Object handler, ModelAndView modelAndView) throws Exception {
        // 空实现
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) throws Exception {
        // 计算响应时间
        long startTime = (long) request.getAttribute(REQUEST_START_TIME);
        long endTime = System.currentTimeMillis();
        long responseTime = endTime - startTime;
        
        // 记录响应信息
        String method = request.getMethod();
        String path = request.getRequestURI();
        String ip = ClientIpUtils.getClientIp(request);
        int statusCode = response.getStatus();
        
        String username = LogUtils.resolveUsername();

        // 记录API访问日志
        LogUtils.logApiAccess(logger, method, path, ip, username, statusCode, responseTime);
        
        // 如果有异常，记录异常信息
        if (ex != null) {
            logger.error("[REQUEST_ERROR] Method: {} | Path: {} | IP: {} | Exception: {}", 
                    method, path, ip, ex.getMessage(), ex);
        }
    }

    /**
     * 获取请求参数
     * @param request HttpServletRequest
     * @return 请求参数Map
     */
    private Map<String, String> getRequestParams(HttpServletRequest request) {
        Map<String, String> params = new HashMap<>();
        Enumeration<String> paramNames = request.getParameterNames();
        while (paramNames.hasMoreElements()) {
            String paramName = paramNames.nextElement();
            String paramValue = request.getParameter(paramName);
            params.put(paramName, paramValue);
        }
        return params;
    }
}
