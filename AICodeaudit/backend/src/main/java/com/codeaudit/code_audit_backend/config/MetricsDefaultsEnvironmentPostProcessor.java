package com.codeaudit.code_audit_backend.config;

import java.util.HashMap;
import java.util.Map;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

/**
 * 可观测默认值（微服务改造 M0）：以 addLast 低优先级注入
 * management 端点暴露与 Redis 健康联动默认值——用户在 application*.properties
 * 中的显式配置始终优先生效，故不修改任何既有配置文件。
 */
public class MetricsDefaultsEnvironmentPostProcessor implements EnvironmentPostProcessor {

    private static final String SOURCE_NAME = "auditMetricsDefaults";

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        Map<String, Object> defaults = new HashMap<String, Object>();
        if (environment.getProperty("management.endpoints.web.exposure.include") == null) {
            defaults.put("management.endpoints.web.exposure.include", "health,info,prometheus");
        }
        if (environment.getProperty("management.health.redis.enabled") == null) {
            // Redis 只在事件总线启用时参与健康检查，避免可选依赖拉低 health
            String eventbusEnabled = environment.getProperty("audit.eventbus.enabled", "false");
            defaults.put("management.health.redis.enabled", eventbusEnabled);
        }
        if (!defaults.isEmpty()) {
            environment.getPropertySources().addLast(new MapPropertySource(SOURCE_NAME, defaults));
        }
    }
}
