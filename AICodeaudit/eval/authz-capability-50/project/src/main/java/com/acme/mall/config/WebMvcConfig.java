package com.acme.mall.config;

import com.acme.mall.auth.CsrfTokenInterceptor;
import com.acme.mall.auth.LoginTokenInterceptor;
import com.acme.mall.auth.RoleGateInterceptor;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * 拦截器注册。登录态在最前，角色与表单令牌随后；
 * /api/inner/** 为内部系统间调用通道，不经过登录态拦截器；
 * /api/public/** 为匿名浏览区。
 */
@Configuration
public class WebMvcConfig implements WebMvcConfigurer {

    private final LoginTokenInterceptor loginTokenInterceptor;
    private final RoleGateInterceptor roleGateInterceptor;
    private final CsrfTokenInterceptor csrfTokenInterceptor;

    public WebMvcConfig(LoginTokenInterceptor loginTokenInterceptor,
                        RoleGateInterceptor roleGateInterceptor,
                        CsrfTokenInterceptor csrfTokenInterceptor) {
        this.loginTokenInterceptor = loginTokenInterceptor;
        this.roleGateInterceptor = roleGateInterceptor;
        this.csrfTokenInterceptor = csrfTokenInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(loginTokenInterceptor)
                .addPathPatterns("/api/**")
                .excludePathPatterns("/api/public/**", "/api/inner/**")
                .order(10);
        registry.addInterceptor(roleGateInterceptor)
                .addPathPatterns("/api/**")
                .order(20);
        registry.addInterceptor(csrfTokenInterceptor)
                .addPathPatterns("/api/**")
                .order(30);
    }
}
