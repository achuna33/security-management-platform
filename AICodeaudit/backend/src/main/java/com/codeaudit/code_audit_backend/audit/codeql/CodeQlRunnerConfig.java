package com.codeaudit.code_audit_backend.audit.codeql;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;

/**
 * CQL-4：CodeQL runner 配置校验。非法值抛 {@link IllegalArgumentException}（HTTP 400）。
 */
public final class CodeQlRunnerConfig {

    private CodeQlRunnerConfig() {
    }

    public static String validateMode(String mode) {
        if (mode == null || mode.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "CODEQL_CONFIG_INVALID: codeql.runner.mode 不能为空，仅允许 docker 或 local");
        }
        String normalized = mode.trim().toLowerCase(Locale.ROOT);
        if (!"docker".equals(normalized) && !"local".equals(normalized)) {
            throw new IllegalArgumentException(
                    "CODEQL_CONFIG_INVALID: codeql.runner.mode=" + mode + " 非法，仅允许 docker 或 local");
        }
        return normalized;
    }

    public static void validateLocalCli(String mode, String cliPath) {
        if (!"local".equals(validateMode(mode))) {
            return;
        }
        if (cliPath == null || cliPath.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "CODEQL_CONFIG_INVALID: mode=local 时必须配置 codeql.cli.path");
        }
        Path path = Paths.get(cliPath.trim());
        if (!Files.exists(path)) {
            throw new IllegalArgumentException(
                    "CODEQL_CONFIG_INVALID: codeql.cli.path 不存在: " + cliPath);
        }
    }
}
