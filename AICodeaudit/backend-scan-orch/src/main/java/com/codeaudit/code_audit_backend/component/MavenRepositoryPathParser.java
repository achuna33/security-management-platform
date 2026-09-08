package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

/**
 * 从 Maven 仓库路径布局推断 GAV，例如
 * {@code org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar}。
 */
public final class MavenRepositoryPathParser {

    private MavenRepositoryPathParser() {
    }

    public static ResolvedDependency tryParseFromPath(String entryPath) {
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
        if (!fileName.endsWith(".jar") && !fileName.endsWith(".war") && !fileName.endsWith(".ear")) {
            return null;
        }
        String baseName = fileName.substring(0, fileName.lastIndexOf('.'));
        String pathWithoutFile = slash >= 0 ? normalized.substring(0, slash) : "";
        if (!StringUtils.hasText(pathWithoutFile)) {
            return null;
        }
        int versionSlash = pathWithoutFile.lastIndexOf('/');
        if (versionSlash < 0) {
            return null;
        }
        String version = pathWithoutFile.substring(versionSlash + 1);
        int artifactSlash = pathWithoutFile.lastIndexOf('/', versionSlash - 1);
        if (artifactSlash < 0) {
            return null;
        }
        String artifactId = pathWithoutFile.substring(artifactSlash + 1, versionSlash);
        String groupPath = pathWithoutFile.substring(0, artifactSlash);
        if (!StringUtils.hasText(artifactId) || !StringUtils.hasText(version) || !StringUtils.hasText(groupPath)) {
            return null;
        }
        String expectedFile = artifactId + "-" + version;
        if (!baseName.equals(expectedFile) && !baseName.startsWith(expectedFile + "-")) {
            return null;
        }
        String groupId = groupPath.replace('/', '.');
        String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
        if (coordinate == null || PackageCoordinateNormalizer.isUnresolvedVersion(version)) {
            return null;
        }
        return ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(coordinate)
                .version(version.trim())
                .scope("runtime")
                .sourcePath(entryPath)
                .direct(false)
                .versionResolved(true)
                .resolutionConfidence("high")
                .resolutionSource("runtime-lib")
                .build();
    }
}
