package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.utils.LogDirectoryResolver;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * 在 logback 初始化前解析日志目录，供 logback-spring.xml 与 SystemLogServiceImpl 共用。
 */
public class LogDirectoryEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    static final String RESOLVED_LOG_DIR_PROPERTY = "AICODEAUDIT_LOG_DIR";

    /** 在 application.properties / application-local.properties 加载之后再解析 */
    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 11;
    }

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        String configured = environment.getProperty("app.logs.directory");
        if (configured == null || configured.trim().isEmpty()) {
            configured = environment.getProperty("logging.file.path", "logs");
        }
        Path resolved = LogDirectoryResolver.resolve(configured);
        Map<String, Object> map = new HashMap<String, Object>();
        map.put(RESOLVED_LOG_DIR_PROPERTY, resolved.toString());
        environment.getPropertySources().addFirst(new MapPropertySource("aicodeauditLogDirectory", map));
    }
}
