package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.springframework.core.env.Environment;

/**
 * @deprecated 使用 {@link EnvConfig}。
 */
@Deprecated
public final class DifyRuntimeConfig {

    private DifyRuntimeConfig() {
    }

    public static String readValue(Environment environment,
                                   EnvVariableRepository envRepo,
                                   String key,
                                   String defaultValue) {
        return EnvConfig.readValue(environment, envRepo, key, defaultValue);
    }

    public static String readDifyApiUrl(Environment environment,
                                        EnvVariableRepository envRepo) {
        return EnvConfig.readDifyApiUrl(environment, envRepo);
    }

    public static String readDifyReportApiUrl(Environment environment,
                                              EnvVariableRepository envRepo) {
        return EnvConfig.readDifyReportApiUrl(environment, envRepo);
    }
}
