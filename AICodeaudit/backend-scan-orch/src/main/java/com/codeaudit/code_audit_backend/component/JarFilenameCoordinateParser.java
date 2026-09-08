package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 从 JAR 文件名推断 artifactId 与版本（无 groupId 时的兜底）。
 */
public final class JarFilenameCoordinateParser {

    private static final Pattern VERSION_START = Pattern.compile("^\\d");

    private JarFilenameCoordinateParser() {
    }

    public static ResolvedDependency tryParseFromFilename(String entryPath) {
        if (!StringUtils.hasText(entryPath)) {
            return null;
        }
        String normalized = entryPath.replace('\\', '/');
        int bang = normalized.lastIndexOf('!');
        if (bang >= 0) {
            normalized = normalized.substring(bang + 1);
        }
        int slash = normalized.lastIndexOf('/');
        String fileName = slash >= 0 ? normalized.substring(slash + 1) : normalized;
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".jar") && !lower.endsWith(".war") && !lower.endsWith(".ear")) {
            return null;
        }
        String baseName = fileName.substring(0, fileName.lastIndexOf('.'));
        String version = extractVersion(baseName);
        String artifactId;
        if (StringUtils.hasText(version)) {
            artifactId = baseName.substring(0, baseName.length() - version.length() - 1);
        } else {
            // activation.jar / aopalliance.jar 等无版本文件名：仍登记 artifact 供组件搜索命中
            artifactId = baseName;
            version = "";
        }
        if (!StringUtils.hasText(artifactId)) {
            return null;
        }
        boolean unresolved = !StringUtils.hasText(version)
                || PackageCoordinateNormalizer.isUnresolvedVersion(version);
        return ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(artifactId.trim())
                .version(version != null ? version.trim() : "")
                .scope("runtime")
                .sourcePath(entryPath)
                .direct(false)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence("low")
                .resolutionSource("runtime-lib")
                .build();
    }

    static String extractVersion(String baseName) {
        if (!StringUtils.hasText(baseName)) {
            return null;
        }
        int idx = baseName.lastIndexOf('-');
        while (idx > 0) {
            String candidate = baseName.substring(idx + 1);
            if (looksLikeVersion(candidate)) {
                return candidate;
            }
            idx = baseName.lastIndexOf('-', idx - 1);
        }
        return null;
    }

    private static boolean looksLikeVersion(String candidate) {
        if (!StringUtils.hasText(candidate)) {
            return false;
        }
        String trimmed = candidate.trim();
        if (VERSION_START.matcher(trimmed).find()) {
            return true;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        return lower.endsWith(".final") || lower.endsWith(".release") || lower.equals("final")
                || lower.equals("release") || lower.equals("ga");
    }
}
