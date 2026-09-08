package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Component
@Slf4j
public class GradleLockParser {

    public List<ResolvedDependency> parse(byte[] lockBytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (lockBytes == null || lockBytes.length == 0) {
            return deps;
        }
        String content = new String(lockBytes, StandardCharsets.UTF_8);
        for (String rawLine : content.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (!StringUtils.hasText(line) || line.startsWith("#")) {
                continue;
            }
            if ("empty=".equals(line)) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String coordinate = line.substring(0, eq).trim();
            String configuration = line.substring(eq + 1).trim();
            ResolvedDependency dep = parseCoordinate(coordinate, configuration, sourcePath);
            if (dep != null) {
                deps.add(dep);
            }
        }
        return deps;
    }

    private ResolvedDependency parseCoordinate(String coordinate, String configuration, String sourcePath) {
        int versionIdx = coordinate.lastIndexOf(':');
        if (versionIdx <= 0 || versionIdx >= coordinate.length() - 1) {
            return null;
        }
        String version = coordinate.substring(versionIdx + 1).trim();
        String rest = coordinate.substring(0, versionIdx);
        int artifactIdx = rest.lastIndexOf(':');
        if (artifactIdx <= 0 || artifactIdx >= rest.length() - 1) {
            return null;
        }
        String groupId = rest.substring(0, artifactIdx).trim();
        String artifactId = rest.substring(artifactIdx + 1).trim();
        String packageName = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
        if (packageName == null || !StringUtils.hasText(version)) {
            return null;
        }
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        return ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(packageName)
                .version(version)
                .scope(mapScope(configuration))
                .sourcePath(sourcePath)
                .direct(true)
                .versionResolved(!unresolved)
                .resolutionConfidence(unresolved ? "unresolved" : "high")
                .resolutionSource("lock")
                .build();
    }

    static String mapScope(String configuration) {
        if (!StringUtils.hasText(configuration)) {
            return "runtime";
        }
        String lower = configuration.toLowerCase();
        if (lower.contains("test")) {
            return "test";
        }
        if (lower.contains("compile") || lower.contains("runtime") || lower.contains("implementation")) {
            return "runtime";
        }
        return "runtime";
    }
}
