package com.codeaudit.verifier.config;

import org.springframework.stereotype.Component;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Component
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
