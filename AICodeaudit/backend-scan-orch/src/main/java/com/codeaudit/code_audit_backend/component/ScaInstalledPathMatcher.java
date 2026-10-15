package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.util.Locale;

/**
 * 依赖安装目录判定：拉取依赖/制品内置的 node_modules、vendor 下的清单文件
 * 按"已安装包自身份"解析（name+精确 version），而非依赖声明段。
 * 按路径段匹配，避免 my-vendor、node_modules-backup 之类目录名误伤。
 */
public final class ScaInstalledPathMatcher {

    private ScaInstalledPathMatcher() {
    }

    public static boolean isNodeModulesPath(String relativePath) {
        return hasPathSegment(relativePath, "node_modules");
    }

    public static boolean isVendorPath(String relativePath) {
        return hasPathSegment(relativePath, "vendor");
    }

    private static boolean hasPathSegment(String relativePath, String segment) {
        if (!StringUtils.hasText(relativePath)) {
            return false;
        }
        String normalized = relativePath.replace('\\', '/').toLowerCase(Locale.ROOT);
        int index = normalized.indexOf(segment);
        while (index >= 0) {
            boolean startOk = index == 0 || normalized.charAt(index - 1) == '/';
            int end = index + segment.length();
            boolean endOk = end >= normalized.length() || normalized.charAt(end) == '/';
            if (startOk && endOk) {
                return true;
            }
            index = normalized.indexOf(segment, index + 1);
        }
        return false;
    }
}
