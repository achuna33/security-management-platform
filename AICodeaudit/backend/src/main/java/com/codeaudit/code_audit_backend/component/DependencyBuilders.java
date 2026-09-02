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
}
