package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

public final class PackageCoordinateNormalizer {

    private PackageCoordinateNormalizer() {
    }

    public static String normalizeEcosystem(String ecosystem) {
        if (!StringUtils.hasText(ecosystem)) {
            return EcosystemNormalizer.MAVEN;
        }
        try {
            return EcosystemNormalizer.toOsv(ecosystem);
        } catch (IllegalArgumentException ex) {
            return ecosystem.trim();
        }
    }

    public static String normalizeMavenCoordinate(String groupId, String artifactId) {
        if (!StringUtils.hasText(groupId) || !StringUtils.hasText(artifactId)) {
            return null;
        }
        return groupId.trim() + ":" + artifactId.trim();
    }

    public static boolean isUnresolvedVersion(String version) {
        if (!StringUtils.hasText(version)) {
            return true;
        }
        String trimmed = version.trim();
        return trimmed.contains("${") || trimmed.contains("@{") || trimmed.startsWith("${");
    }
}
