package com.codeaudit.code_audit_backend.utils.archive;

/**
 * 依赖代码扫描模式：ALL=不在忽略名单里的全扫（默认）；CUSTOM=只扫白名单规则匹配项。
 * 供 {@code DependencyScanPolicy} 体系与 worker 下发使用（字符串常量保持任务 JSON 稳定）。
 */
public final class DependencyScanModes {

    public static final String ALL = "ALL";
    public static final String CUSTOM = "CUSTOM";

    private DependencyScanModes() {
    }

    public static String normalize(String value) {
        return CUSTOM.equalsIgnoreCase(value) ? CUSTOM : ALL;
    }

    public static boolean isCustom(String value) {
        return CUSTOM.equalsIgnoreCase(value);
    }
}
