package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * 解析 Gradle Version Catalog {@code gradle/libs.versions.toml}。
 */
@Component
@Slf4j
public class GradleVersionCatalogParser {

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        if (!content.contains("[libraries]") && !content.contains("group =")) {
            return deps;
        }
        GradleVersionCatalogRegistry registry = new GradleVersionCatalogRegistry();
        registry.ingest(bytes);
        for (GradleVersionCatalogRegistry.Entry entry : registry.getLibraries().values()) {
            String coordinate = entry.coordinate();
            if (coordinate == null) {
                continue;
            }
            boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(entry.getVersion());
            deps.add(ResolvedDependency.builder()
                    .ecosystem("Maven")
                    .packageName(coordinate)
                    .version(StringUtils.hasText(entry.getVersion()) ? entry.getVersion().trim() : null)
                    .scope("compile")
                    .sourcePath(sourcePath)
                    .direct(true)
                    .versionResolved(!unresolved && StringUtils.hasText(entry.getVersion()))
                    .resolutionConfidence(unresolved ? "unresolved" : "medium")
                    .resolutionSource("manifest")
                    .build());
        }
        return deps;
    }
}
