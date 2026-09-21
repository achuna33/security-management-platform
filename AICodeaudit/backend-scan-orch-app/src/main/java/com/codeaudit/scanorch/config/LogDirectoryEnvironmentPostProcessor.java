package com.codeaudit.scanorch.config;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

/**
 * 在 logback 初始化前解析本进程日志目录，写入 AICODEAUDIT_LOG_DIR。
 * 独立进程不走 backend 的仓库根探测，相对路径相对 user.dir。
 */
public class LogDirectoryEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    static final String RESOLVED_LOG_DIR_PROPERTY = "AICODEAUDIT_LOG_DIR";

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
        Path resolved = resolve(configured);
        Map<String, Object> map = new HashMap<String, Object>();
        map.put(RESOLVED_LOG_DIR_PROPERTY, resolved.toString());
        environment.getPropertySources().addFirst(new MapPropertySource("aicodeauditLogDirectory", map));
    }

    public static Path resolve(String configured) {
        String raw = configured == null ? "logs" : configured.trim();
        if (raw.isEmpty()) {
            raw = "logs";
        }
        while (raw.endsWith("/") || raw.endsWith("\\")) {
            raw = raw.substring(0, raw.length() - 1);
        }
        Path p = Paths.get(raw);
        if (p.isAbsolute()) {
            return p.normalize();
        }
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        return cwd.resolve(p).normalize();
    }
}
