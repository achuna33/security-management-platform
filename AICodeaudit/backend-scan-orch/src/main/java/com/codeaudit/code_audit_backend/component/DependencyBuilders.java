package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

/**
 * 构建 {@link ResolvedDependency} 的通用工厂。
 */
public final class DependencyBuilders {

    private DependencyBuilders() {
    }

    public static ResolvedDependency lock(
            String ecosystem,
            String packageName,
            String version,
            String sourcePath,
            boolean direct,
            String scope) {
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        return ResolvedDependency.builder()
                .ecosystem(ecosystem)
                .packageName(packageName.trim())
                .version(StringUtils.hasText(version) ? version.trim() : null)
                .scope(StringUtils.hasText(scope) ? scope : "runtime")
                .sourcePath(sourcePath)
                .direct(direct)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence(unresolved ? "unresolved" : "high")
                .resolutionSource("lock")
                .build();
    }

    public static ResolvedDependency manifest(
            String ecosystem,
            String packageName,
            String version,
            String sourcePath,
            boolean direct,
            String scope) {
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        return ResolvedDependency.builder()
                .ecosystem(ecosystem)
                .packageName(packageName.trim())
                .version(StringUtils.hasText(version) ? version.trim() : null)
                .scope(StringUtils.hasText(scope) ? scope : "runtime")
                .sourcePath(sourcePath)
                .direct(direct)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence(unresolved ? "unresolved" : "medium")
                .resolutionSource("manifest")
                .build();
    }

    /**
     * 依赖安装目录内清单的自身份（node_modules 与 vendor 下各清单文件的根级 name+version）：
     * 版本为安装事实，精确且权威，仅次 lock 完整解析树。
     */
    public static ResolvedDependency installed(
            String ecosystem,
            String packageName,
            String version,
            String sourcePath) {
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        return ResolvedDependency.builder()
                .ecosystem(ecosystem)
                .packageName(packageName.trim())
                .version(StringUtils.hasText(version) ? version.trim() : null)
                .scope("runtime")
                .sourcePath(sourcePath)
                .direct(false)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence(unresolved ? "unresolved" : "high")
                .resolutionSource("installed")
                .build();
    }
}
