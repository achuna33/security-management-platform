package com.acme.mall.auth;

import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.common.RoleLabel;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Arrays;
import java.util.List;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

/**
 * 登录态拦截器：解析令牌或网页会话中的身份，未登录访问受保护路径时拒绝。
 * 开放路径（浏览类接口）允许匿名通过。
 */
@Component
public class LoginTokenInterceptor implements HandlerInterceptor {

    public static final String ATTR_IDENTITY = "mall.identity";
    public static final String SESSION_USER_KEY = "mall.login.user";

    private static final AntPathMatcher MATCHER = new AntPathMatcher();

    /** 匿名可访问的路径，与注册时的排除规则保持一致 */
    private static final List<String> OPEN_PATHS = Arrays.asList(
            "/api/public/**", "/api/inner/**");

    private final TokenKit tokenKit;

    public LoginTokenInterceptor(TokenKit tokenKit) {
        this.tokenKit = tokenKit;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        try {
            CurrentUser user = resolveIdentity(request);
            if (user != null) {
                request.setAttribute(ATTR_IDENTITY, user);
                CurrentUserHolder.set(user);
            }
            String path = InterceptorSupport.rawPath(request);
            for (String open : OPEN_PATHS) {
                if (MATCHER.match(open, path)) {
                    return true;
                }
            }
            if (user == null || user.getUid() == null) {
                throw new BizException(ErrorCode.NOT_LOGIN);
            }
            return true;
        } catch (BizException ex) {
            return InterceptorSupport.writeBizError(response, ex);
        }
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) {
        CurrentUserHolder.clear();
    }

    /**
     * 优先取 Authorization: Bearer 令牌，其次取网页会话中缓存的身份。
     */
    private CurrentUser resolveIdentity(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            TokenPayload payload = tokenKit.verify(header.substring(7).trim());
            return new CurrentUser(payload.getUid(), payload.getUname(),
                    RoleLabel.parse(payload.getRole()), payload.getShopId(), true);
        }
        HttpSession session = request.getSession(false);
        if (session != null) {
            Object cached = session.getAttribute(SESSION_USER_KEY);
            if (cached instanceof CurrentUser) {
                return (CurrentUser) cached;
            }
        }
        return null;
    }
}
