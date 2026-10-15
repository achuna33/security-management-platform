package com.codeaudit.code_audit_backend.utils.archive;

import org.springframework.util.StringUtils;

import java.util.Locale;

/**
 * 依赖代码扫描过滤器（「SAST 与 AI 分析依赖代码」开启时的第二层准入）：
 * ALL＝不在忽略名单里的全扫（默认）；CUSTOM＝只扫白名单规则匹配项（忽略名单不叠加）。
 * 业务源码条目不受过滤（调用方须先以 {@link #isDependencyEntry(String)} 判定是否依赖条目）。
 */
public final class DependencyScanFilter {

    private static final String[] DEPENDENCY_PATH_PREFIXES = {
            "BOOT-INF/lib/", "WEB-INF/lib/", "lib/", "libs/",
            "target/dependency/", ".m2/", "node_modules/", "vendor/"};

    private final boolean customMode;
    private final ComponentIgnoreMatcher ignoreMatcher;
    private final DependencyPatternMatcher customMatcher;

    private DependencyScanFilter(boolean customMode,
            ComponentIgnoreMatcher ignoreMatcher, DependencyPatternMatcher customMatcher) {
        this.customMode = customMode;
        this.ignoreMatcher = ignoreMatcher;
        this.customMatcher = customMatcher;
    }

    public static DependencyScanFilter all(ComponentIgnoreMatcher ignoreMatcher) {
        return new DependencyScanFilter(false, ignoreMatcher, DependencyPatternMatcher.empty());
    }

    public static DependencyScanFilter custom(DependencyPatternMatcher customMatcher) {
        return new DependencyScanFilter(true, ComponentIgnoreMatcher.empty(), customMatcher);
    }

    /** 条目路径是否位于依赖代码内（嵌套归档条目或依赖目录前缀）。 */
    public static boolean isDependencyEntry(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String normalized = path.replace('\\', '/');
        int slash = normalized.lastIndexOf('/');
        String fileName = slash >= 0 ? normalized.substring(slash + 1) : normalized;
        if (fileName.toLowerCase(Locale.ROOT).endsWith(".jar")
                || fileName.toLowerCase(Locale.ROOT).endsWith(".war")
                || fileName.toLowerCase(Locale.ROOT).endsWith(".ear")) {
            return true;
        }
        if (normalized.contains("!")) {
            return true;
        }
        String lower = normalized.toLowerCase(Locale.ROOT);
        for (String prefix : DEPENDENCY_PATH_PREFIXES) {
            if (lower.startsWith(prefix) || lower.contains("/" + prefix) || lower.contains("!" + prefix)) {
                return true;
            }
        }
        return false;
    }

    /** 依赖条目是否应跳过分析（ALL→命中忽略名单；CUSTOM→不匹配白名单）。 */
    public boolean skip(String dependencyEntryPath) {
        if (customMode) {
            return !customMatcher.matches(dependencyEntryPath);
        }
        return ignoreMatcher.matches(dependencyEntryPath);
    }

    public boolean isCustomMode() {
        return customMode;
    }

    public ComponentIgnoreMatcher ignoreMatcher() {
        return ignoreMatcher;
    }

    /** 指纹摘要：模式 + 白名单规则（ALL 模式的名单前缀/stems 已有既定指纹通道）。 */
    public String digestSummary() {
        return customMode ? "custom:" + customMatcher.digestSummary() : "all";
    }
}
