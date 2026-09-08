package com.codeaudit.code_audit_backend.neo4j.service;

import org.neo4j.driver.exceptions.TransientException;
import org.springframework.dao.TransientDataAccessException;
import org.springframework.util.StringUtils;

import java.util.Locale;

public final class Neo4jFailureClassifier {

    private Neo4jFailureClassifier() {
    }

    public static boolean isAuthenticationFailure(Throwable throwable) {
        return containsSignal(throwable,
                "neo.clienterror.security.authentication",
                "authenticationratelimit",
                "incorrect authentication details",
                "unauthorized",
                "authentication failed",
                "credentials expired",
                "password change required");
    }

    public static String buildAuthenticationFailureMessage() {
        return "Neo4j 认证失败或已触发认证限流，请检查生产环境 spring.neo4j.uri、"
                + "spring.neo4j.authentication.username、spring.neo4j.authentication.password "
                + "是否与 Neo4j 实例一致；修正后等待 Neo4j 限流窗口恢复或重启 Neo4j 再重新扫描。";
    }

    public static boolean isTransientFailure(Throwable throwable) {
        Throwable current = throwable;
        int depth = 0;
        while (current != null && depth < 12) {
            if (current instanceof TransientException
                    || current instanceof TransientDataAccessException) {
                return true;
            }
            current = current.getCause();
            depth++;
        }
        return containsSignal(throwable,
                "neo.transienterror",
                "deadlockdetected",
                "deadlock detected",
                "forseticlient",
                "can't acquire exclusive",
                "cannot acquire exclusive",
                "lock acquisition timeout");
    }

    private static boolean containsSignal(Throwable throwable, String... signals) {
        Throwable current = throwable;
        int depth = 0;
        while (current != null && depth < 12) {
            String message = current.getMessage();
            if (StringUtils.hasText(message)) {
                String lower = message.toLowerCase(Locale.ROOT);
                for (String signal : signals) {
                    if (lower.contains(signal)) {
                        return true;
                    }
                }
            }
            String className = current.getClass().getName().toLowerCase(Locale.ROOT);
            for (String signal : signals) {
                if (className.contains(signal)) {
                    return true;
                }
            }
            current = current.getCause();
            depth++;
        }
        return false;
    }
}
