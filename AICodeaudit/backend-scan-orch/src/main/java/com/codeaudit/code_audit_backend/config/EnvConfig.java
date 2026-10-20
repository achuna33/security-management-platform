package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;

/**
 * 环境变量读取：Spring Environment → getenv → env_variables 表 → 默认值。
 * 不绑定任何外部编排产品。
 */
public final class EnvConfig {

    private EnvConfig() {
    }

    public static String readValue(Environment environment,
                                   EnvVariableRepository envRepo,
                                   String key,
                                   String defaultValue) {
        String runtimeValue = firstNonBlank(
                environment != null ? environment.getProperty(key) : null,
                System.getenv(key));
        if (StringUtils.hasText(runtimeValue)) {
            return normalizeValue(runtimeValue);
        }

        if (envRepo != null) {
            try {
                EnvVariable env = envRepo.findByVarName(key).orElse(null);
                if (env != null && env.isEnabled() && StringUtils.hasText(env.getVarValue())) {
                    return normalizeValue(env.getVarValue());
                }
            } catch (Exception ignored) {
                // fall through to default
            }
        }

        return normalizeValue(defaultValue);
    }

    private static String normalizeValue(String value) {
        if (!StringUtils.hasText(value)) {
            return value;
        }
        return value.trim();
    }

    private static String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return null;
    }
}
