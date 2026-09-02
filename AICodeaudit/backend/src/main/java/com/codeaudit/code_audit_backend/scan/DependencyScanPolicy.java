package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;

/**
 * 依赖代码只在组件漏洞扫描开启时进入漏洞分析；SDK/JAR 源码搜索不属于扫描策略。
 */
public final class DependencyScanPolicy {

    private DependencyScanPolicy() {
    }

    public static boolean includesDependencyCode(ScanOptions options, ProjectConfig fallbackConfig) {
        if (options != null && options.getScanComponentVulnerabilities() != null) {
            return Boolean.TRUE.equals(options.getScanComponentVulnerabilities());
        }
        return includesDependencyCode(fallbackConfig);
    }

    public static boolean includesDependencyCode(ProjectConfig config) {
        return config != null && Boolean.TRUE.equals(config.getScanComponentVulnerabilities());
    }

    public static int effectiveArchiveDepth(int configuredDepth, boolean includeDependencyCode) {
        return includeDependencyCode ? Math.max(1, configuredDepth) : 1;
    }
}
