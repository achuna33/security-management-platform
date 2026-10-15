package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;

/**
 * 依赖代码进入 SAST 分析的统一门控：「SAST 与 AI 分析依赖代码」（analyzeDependencyCode，
 * 默认关闭）单独决定，与组件漏洞扫描（SCA 清单/CVE）相互独立；组件忽略名单在门内按组件粒度再排除。
 * 旧任务 JSON 无 analyzeDependencyCode 字段时按关闭处理（null → false）。
 */
public final class DependencyScanPolicy {

    private DependencyScanPolicy() {
    }

    public static boolean includesDependencyCode(ScanOptions options, ProjectConfig fallbackConfig) {
        if (options != null && options.getAnalyzeDependencyCode() != null) {
            return Boolean.TRUE.equals(options.getAnalyzeDependencyCode());
        }
        return includesDependencyCode(fallbackConfig);
    }

    public static boolean includesDependencyCode(ProjectConfig config) {
        return config != null && Boolean.TRUE.equals(config.getAnalyzeDependencyCode());
    }

    public static int effectiveArchiveDepth(int configuredDepth, boolean includeDependencyCode) {
        return includeDependencyCode ? Math.max(1, configuredDepth) : 1;
    }
}
