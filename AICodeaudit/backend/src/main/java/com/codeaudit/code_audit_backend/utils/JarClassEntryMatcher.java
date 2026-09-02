package com.codeaudit.code_audit_backend.utils;

/**
 * JAR/ZIP 内类文件路径与类名的严格匹配工具。
 * <p>
 * 避免简单类名后缀误命中，例如查找 {@code FileAdminController} 时
 * 不应匹配 {@code CmsWebFileAdminController.class}。
 */
public final class JarClassEntryMatcher {

    private JarClassEntryMatcher() {
    }

    /**
     * 从全限定类名提取简单类名（最后一个 {@code .} 之后）。
     */
    public static String extractSimpleName(String className) {
        if (className == null || className.isEmpty()) {
            return "";
        }
        int dot = className.lastIndexOf('.');
        return dot >= 0 ? className.substring(dot + 1) : className;
    }

    /**
     * 从 entry 路径（{@code /} 分隔）提取文件名中的简单类名（不含扩展名）。
     */
    public static String entrySimpleName(String entryPath, String extension) {
        if (entryPath == null || extension == null || !entryPath.endsWith(extension)) {
            return "";
        }
        String withoutExt = entryPath.substring(0, entryPath.length() - extension.length());
        int slash = withoutExt.lastIndexOf('/');
        return slash >= 0 ? withoutExt.substring(slash + 1) : withoutExt;
    }

    /**
     * entry 路径的简单类名是否与指定简单类名完全一致（非子串）。
     */
    public static boolean entryMatchesSimpleName(String entryPath, String simpleName, String extension) {
        if (simpleName == null || simpleName.isEmpty()) {
            return false;
        }
        return simpleName.equals(entrySimpleName(entryPath, extension));
    }

    /**
     * 判断规范化后的 entry 是否与请求的类名匹配（FQN 精确 / 部分包路径 / 简单类名精确）。
     */
    public static boolean matchesClassEntry(String normalizedEntry, String extension,
                                            String requestedClassName, String classEntryPath) {
        if (normalizedEntry == null || requestedClassName == null) {
            return false;
        }
        if (normalizedEntry.equals(classEntryPath)) {
            return true;
        }
        String fqnSuffix = "/" + classEntryPath;
        if (normalizedEntry.endsWith(fqnSuffix)) {
            return true;
        }
        String simpleName = extractSimpleName(requestedClassName);
        return entryMatchesSimpleName(normalizedEntry, simpleName, extension);
    }

    /**
     * 判断 JAR 内 .java 源文件对应的全限定类名是否与请求类名匹配。
     */
    public static boolean matchesJavaClassFqn(String javaClassFqn, String requestedClassName) {
        if (javaClassFqn == null || requestedClassName == null) {
            return false;
        }
        if (javaClassFqn.equals(requestedClassName)) {
            return true;
        }
        String requestedSimple = extractSimpleName(requestedClassName);
        if (requestedClassName.contains(".") && !requestedClassName.equals(requestedSimple)) {
            return javaClassFqn.endsWith("." + requestedClassName);
        }
        return requestedSimple.equals(extractSimpleName(javaClassFqn));
    }

    /**
     * 在多个候选 entry 中取路径最短者（通常对应最精确的包路径）。
     */
    public static String pickShortestEntry(String currentBest, String candidate) {
        if (candidate == null) {
            return currentBest;
        }
        if (currentBest == null || candidate.length() < currentBest.length()) {
            return candidate;
        }
        return currentBest;
    }
}
