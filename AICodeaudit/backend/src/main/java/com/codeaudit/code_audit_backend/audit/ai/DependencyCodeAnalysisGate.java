package com.codeaudit.code_audit_backend.audit.ai;

import org.springframework.util.StringUtils;

import java.util.Locale;

/**
 * 依赖代码分析关闭时的 AI 审计豁免闸门：项目未开启「SAST 与 AI 分析依赖代码」时，
 * 台账中位于依赖代码内（嵌套 jar 条目或依赖目录）的存量/重审命中不派发 LLM，
 * 以豁免码落 skipped 终态；组件版本风险仍由 SCA 组件扫描报告。
 */
public final class DependencyCodeAnalysisGate {

    public static final String EXEMPT_CODE = "DEPENDENCY_CODE_EXEMPT";
    public static final String EXEMPT_MESSAGE =
            "依赖代码分析未启用：该命中位于依赖代码内，SAST/AI 分析已跳过；组件版本风险见 SCA 组件扫描。";

    private static final String[] DEPENDENCY_PATH_PREFIXES = {
            "BOOT-INF/lib/", "WEB-INF/lib/", "lib/", "libs/",
            "target/dependency/", ".m2/", "node_modules/", "vendor/"};

    private DependencyCodeAnalysisGate() {
    }

    /** file 是否位于依赖代码内：嵌套归档条目（含 !）或依赖目录前缀。 */
    public static boolean isDependencyCodePath(String file) {
        if (!StringUtils.hasText(file)) {
            return false;
        }
        String normalized = file.trim().replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        String lower = normalized.toLowerCase(Locale.ROOT);
        if (lower.contains("!")) {
            return true;
        }
        for (String prefix : DEPENDENCY_PATH_PREFIXES) {
            if (lower.startsWith(prefix) || lower.contains("/" + prefix)) {
                return true;
            }
        }
        return false;
    }
}
