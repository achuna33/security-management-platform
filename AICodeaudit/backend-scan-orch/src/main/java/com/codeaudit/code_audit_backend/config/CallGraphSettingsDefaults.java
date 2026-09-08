package com.codeaudit.code_audit_backend.config;

/**
 * 内置 SAST / 调用图推荐默认配置。
 */
public final class CallGraphSettingsDefaults {

    /**
     * 推荐 2 层：外层 JAR + Spring Boot {@code BOOT-INF/lib/*.jar} 一层嵌套。
     */
    public static final int UNPACK_MAX_DEPTH = 2;

    public static final int UNPACK_HARD_CAP = 10;

    /** 默认扫描模式：full | incremental | auto */
    public static final String DEFAULT_SCAN_MODE = "full";

    /** Java 源码调用图默认算法：AST | JavaParser */
    public static final String DEFAULT_JAVA_SOURCE_GRAPH = "AST";

    private CallGraphSettingsDefaults() {
    }

    public static String normalizeJavaSourceGraphAlgorithm(String algorithm) {
        if (algorithm == null) {
            return DEFAULT_JAVA_SOURCE_GRAPH;
        }
        String normalized = algorithm.trim();
        if ("AST".equalsIgnoreCase(normalized) || "JavaParser".equalsIgnoreCase(normalized)) {
            return "AST".equalsIgnoreCase(normalized) ? "AST" : "JavaParser";
        }
        return DEFAULT_JAVA_SOURCE_GRAPH;
    }

    public static String normalizeScanMode(String mode) {
        if (mode == null) {
            return DEFAULT_SCAN_MODE;
        }
        String normalized = mode.trim().toLowerCase();
        if ("incremental".equals(normalized) || "auto".equals(normalized) || "full".equals(normalized)) {
            return normalized;
        }
        return DEFAULT_SCAN_MODE;
    }

    public static int normalizeUnpackMaxDepth(int value) {
        if (value < 1) {
            return 1;
        }
        return Math.min(value, UNPACK_HARD_CAP);
    }
}
