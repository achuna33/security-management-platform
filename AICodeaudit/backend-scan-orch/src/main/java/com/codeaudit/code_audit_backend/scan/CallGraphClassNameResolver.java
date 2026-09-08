package com.codeaudit.code_audit_backend.scan;

import org.springframework.util.StringUtils;

/**
 * 制品 entry 路径 → 规范化路径 / FQN 类名（调用图与增量扫描共用）。
 */
public final class CallGraphClassNameResolver {

    private static final String SRC_MAIN_JAVA = "src/main/java/";

    private CallGraphClassNameResolver() {
    }

    /**
     * 规范化制品 entry 路径（去嵌套 JAR 前缀、BOOT-INF、src/main/java 锚点等）。
     */
    public static String normalizeEntryPath(String path) {
        if (!StringUtils.hasText(path)) {
            return "";
        }
        String normalized = path.trim().replace('\\', '/');
        int bang = normalized.lastIndexOf('!');
        if (bang >= 0) {
            normalized = normalized.substring(bang + 1);
        }
        while (normalized.startsWith("./")) {
            normalized = normalized.substring(2);
        }
        if (normalized.startsWith("BOOT-INF/classes/")) {
            normalized = normalized.substring("BOOT-INF/classes/".length());
        }
        if (normalized.startsWith("WEB-INF/classes/")) {
            normalized = normalized.substring("WEB-INF/classes/".length());
        }
        int marker = normalized.indexOf(SRC_MAIN_JAVA);
        if (marker >= 0) {
            normalized = normalized.substring(marker);
        }
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        return normalized;
    }

    /**
     * 制品 entry → 全限定类名（不含 {@code .java} / {@code .class}）。
     */
    public static String entryToClassName(String entryName) {
        String normalized = normalizeEntryPath(entryName);
        if (!StringUtils.hasText(normalized)) {
            return "";
        }
        String classPath = normalized;
        if (classPath.startsWith(SRC_MAIN_JAVA)) {
            classPath = classPath.substring(SRC_MAIN_JAVA.length());
        }
        if (classPath.endsWith(".java")) {
            return classPath.substring(0, classPath.length() - 5).replace('/', '.');
        }
        if (classPath.endsWith(".class")) {
            return classPath.substring(0, classPath.length() - 6).replace('/', '.');
        }
        return classPath.replace('/', '.');
    }

    /**
     * {@code .java} entry 在分流 map 中使用的相对 key（去 {@code src/main/java/} 前缀）。
     */
    public static String javaMapKey(String rawEntryKey) {
        if (!StringUtils.hasText(rawEntryKey) || !rawEntryKey.endsWith(".java")) {
            return "";
        }
        String key = rawEntryKey;
        int idx = key.indexOf(SRC_MAIN_JAVA);
        if (idx >= 0) {
            key = key.substring(idx + SRC_MAIN_JAVA.length());
        }
        while (key.startsWith("/")) {
            key = key.substring(1);
        }
        return key;
    }

    /**
     * normalize 冲突时是否用新 entry 覆盖旧 entry（优先 {@code src/main/java/}，其次更长路径）。
     */
    public static boolean shouldPreferJavaEntry(String existingRawKey, String newRawKey) {
        int existingPriority = javaEntryPriority(existingRawKey);
        int newPriority = javaEntryPriority(newRawKey);
        if (newPriority != existingPriority) {
            return newPriority > existingPriority;
        }
        return newRawKey.length() > existingRawKey.length();
    }

    private static int javaEntryPriority(String rawKey) {
        if (rawKey == null) {
            return 0;
        }
        if (rawKey.contains(SRC_MAIN_JAVA)) {
            return 2;
        }
        if (rawKey.contains("/src/")) {
            return 1;
        }
        return 0;
    }
}
