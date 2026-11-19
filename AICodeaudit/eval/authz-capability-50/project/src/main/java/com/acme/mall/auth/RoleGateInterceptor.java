package com.acme.mall.auth;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.common.RoleLabel;
import com.acme.mall.config.SecurityConfig;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.List;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * 角色拦截器：入口方法或类上标了 {@link RoleGate} 时按注解执行；
 * 未标注的方法若落在运营后台保护区域内，则统一要求管理员层级。
 */
@Component
public class RoleGateInterceptor implements HandlerInterceptor {

    private static final AntPathMatcher MATCHER = new AntPathMatcher();

    /** 商家工作台路径前缀，要求商家层级及以上（按解码后的路径判断） */
    private static final String MERCHANT_PREFIX = "/api/merchant/";

    private final SecurityConfig securityConfig;

    public RoleGateInterceptor(SecurityConfig securityConfig) {
        this.securityConfig = securityConfig;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        try {
            if (!(handler instanceof HandlerMethod)) {
                return true;
            }
            HandlerMethod handlerMethod = (HandlerMethod) handler;
            RoleGate gate = handlerMethod.getMethodAnnotation(RoleGate.class);
            if (gate == null) {
                gate = handlerMethod.getBeanType().getAnnotation(RoleGate.class);
            }
            String path = InterceptorSupport.rawPath(request);
            if (gate != null) {
                enforceAnnotation(gate, handlerMethod);
            } else {
                enforceMerchantWorkbench(request.getServletPath());
                enforceConsoleArea(path);
            }
            return true;
        } catch (BizException ex) {
            return InterceptorSupport.writeBizError(response, ex);
        }
    }

    private void enforceAnnotation(RoleGate gate, HandlerMethod handlerMethod) {
        CurrentUser user = CurrentUserHolder.get();
        if (user == null || user.getUid() == null) {
            throw new BizException(ErrorCode.NOT_LOGIN);
        }
        for (String allowed : gate.value()) {
            if (user.getRole() == RoleLabel.parse(allowed)) {
                return;
            }
        }
        throw new BizException(ErrorCode.NO_PERMISSION,
                "角色 " + user.getRole() + " 无权访问 " + handlerMethod.getMethod().getName());
    }

    /**
     * 商家工作台兜底：前缀内接口要求商家层级及以上。
     */
    private void enforceMerchantWorkbench(String path) {
        if (!path.startsWith(MERCHANT_PREFIX)) {
            return;
        }
        CurrentUser user = CurrentUserHolder.get();
        if (user == null || !user.atLeast(RoleLabel.MERCHANT)) {
            throw new BizException(ErrorCode.NO_PERMISSION, "商家工作台仅限商家账号访问");
        }
    }

    /**
     * 后台保护区域兜底：区域内的接口未单独标注角色时，要求管理员层级。
     */
    private void enforceConsoleArea(String path) {
        List<String> areaPatterns = securityConfig.getAreaPatterns();
        for (String pattern : areaPatterns) {
            if (MATCHER.match(pattern, path)) {
                CurrentUser user = CurrentUserHolder.get();
                if (user == null || !user.atLeast(RoleLabel.ADMIN)) {
                    throw new BizException(ErrorCode.NO_PERMISSION, "后台区域仅限管理员账号访问");
                }
                return;
            }
        }
    }
}
