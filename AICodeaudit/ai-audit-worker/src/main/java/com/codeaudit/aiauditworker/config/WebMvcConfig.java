package com.codeaudit.aiauditworker.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebMvcConfig implements WebMvcConfigurer {

    private final WorkerAuthInterceptor workerAuthInterceptor;

    public WebMvcConfig(WorkerAuthInterceptor workerAuthInterceptor) {
        this.workerAuthInterceptor = workerAuthInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(workerAuthInterceptor).addPathPatterns("/worker/v1/**");
    }
}
