package com.codeaudit.code_audit_backend.utils.archive;

import org.springframework.util.StringUtils;

import java.util.List;

/**
 * 统一处理目录与归档条目的黑名单匹配。
 */
public final class ArchiveBlacklistMatcher {

    private ArchiveBlacklistMatcher() {
    }

    public static boolean matches(String fullPath, List<String> blacklistPrefixes) {
        if (!StringUtils.hasText(fullPath) || blacklistPrefixes == null || blacklistPrefixes.isEmpty()) {
            return false;
        }
        String normalizedPath = normalizePath(fullPath);
        for (String prefix : blacklistPrefixes) {
            String normalizedPrefix = normalizePrefix(prefix);
            if (!StringUtils.hasText(normalizedPrefix)) {
                continue;
            }
            if (normalizedPath.startsWith(normalizedPrefix)
                    || normalizedPath.contains("!" + normalizedPrefix)
                    || normalizedPath.contains("/" + normalizedPrefix)) {
                return true;
            }
        }
        return false;
    }

    public static String normalizePrefix(String value) {
        if (value == null) {
            return "";
        }
        String dir = value.trim().replace('\\', '/');
        while (dir.startsWith("/")) {
            dir = dir.substring(1);
        }
        if (dir.isEmpty()) {
            return "";
        }
        if (!dir.endsWith("/")) {
            dir = dir + "/";
        }
        return dir;
    }

    public static String normalizePath(String value) {
        if (value == null) {
            return "";
        }
        String normalized = value.trim().replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        return normalized;
    }
}
