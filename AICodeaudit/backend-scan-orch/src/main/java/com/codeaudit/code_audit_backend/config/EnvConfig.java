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
            return normalizeValue(key, runtimeValue);
        }

        if (envRepo != null) {
            try {
                EnvVariable env = envRepo.findByVarName(key).orElse(null);
                if (env != null && env.isEnabled() && StringUtils.hasText(env.getVarValue())) {
                    return normalizeValue(key, env.getVarValue());
                }
            } catch (Exception ignored) {
                // fall through to default
            }
        }

        return normalizeValue(key, defaultValue);
    }

    /** @deprecated 遗留 DIFY_* 键读取；新代码用 {@link #readValue}。 */
    @Deprecated
    public static String readDifyApiUrl(Environment environment,
                                        EnvVariableRepository envRepo) {
        return readValue(environment, envRepo, "DIFY_API_URL", DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL);
    }

    /** @deprecated 遗留 DIFY_* 键读取；新代码用 {@link #readValue}。 */
    @Deprecated
    public static String readDifyReportApiUrl(Environment environment,
                                              EnvVariableRepository envRepo) {
        return readValue(environment, envRepo, "DIFY_REPORT_API_URL", DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL);
    }

    private static String normalizeValue(String key, String value) {
        if (!StringUtils.hasText(value)) {
            return value;
        }
        String normalized = value.trim();
        if ("DIFY_API_URL".equals(key) || "DIFY_REPORT_API_URL".equals(key)) {
            if (normalized.contains("/v1/")) {
                return normalized;
            }
            return normalizeBase(normalized) + "/v1/chat-messages";
        }
        return normalized;
    }

    private static String normalizeBase(String value) {
        String base = value == null ? "" : value.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        int idx = base.indexOf("/v1/");
        if (idx > 0) {
            base = base.substring(0, idx);
        }
        if (base.endsWith("/v1")) {
            base = base.substring(0, base.length() - 3);
        }
        return base;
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
