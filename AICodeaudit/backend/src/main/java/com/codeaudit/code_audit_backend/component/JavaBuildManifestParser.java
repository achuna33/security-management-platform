package com.codeaudit.code_audit_backend.component;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * 按文件名路由 Java / SBOM 清单解析器。
 */
@Service
@RequiredArgsConstructor
public class JavaBuildManifestParser {

    private final MavenPomParser mavenPomParser;
    private final GradleLockParser gradleLockParser;
    private final GradleBuildParser gradleBuildParser;
    private final GradleVersionCatalogParser gradleVersionCatalogParser;
    private final IvyDependencyParser ivyDependencyParser;
    private final SbtBuildParser sbtBuildParser;
    private final BazelModuleParser bazelModuleParser;
    private final BazelWorkspaceMavenParser bazelWorkspaceMavenParser;
    private final MavenLockJsonParser mavenLockJsonParser;
    private final SyftJsonParser syftJsonParser;
    private final CycloneDxJsonParser cycloneDxJsonParser;

    public List<ResolvedDependency> parse(byte[] bytes, String fileName, String relativePath) {
        return parse(bytes, fileName, relativePath, ScaExtractionContext.none());
    }

    public List<ResolvedDependency> parse(
            byte[] bytes,
            String fileName,
            String relativePath,
            ScaExtractionContext context) {
        if (bytes == null || bytes.length == 0 || !StringUtils.hasText(fileName)) {
            return Collections.emptyList();
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        String rel = relativePath != null ? relativePath.replace('\\', '/') : lower;
        ScaExtractionContext ctx = context != null ? context : ScaExtractionContext.none();

        if ("pom.xml".equalsIgnoreCase(fileName)) {
            if (ctx.hasScanRoot()) {
                return mavenPomParser.parse(bytes, rel, ctx.getScanRoot());
            }
            return mavenPomParser.parse(bytes, rel);
        }
        if ("gradle.lockfile".equalsIgnoreCase(fileName)) {
            return gradleLockParser.parse(bytes, rel);
        }
        if ("build.gradle".equalsIgnoreCase(fileName) || "build.gradle.kts".equalsIgnoreCase(fileName)) {
            return gradleBuildParser.parse(bytes, rel, ctx.getGradleCatalog(), ctx);
        }
        if ("ivy.xml".equalsIgnoreCase(fileName)) {
            return ivyDependencyParser.parse(bytes, rel);
        }
        if ("build.sbt".equalsIgnoreCase(fileName) || lower.endsWith(".sbt")) {
            return sbtBuildParser.parse(bytes, rel);
        }
        if (rel.endsWith("gradle/libs.versions.toml") || rel.endsWith("libs.versions.toml")) {
            return gradleVersionCatalogParser.parse(bytes, rel);
        }
        if ("module.bazel".equalsIgnoreCase(fileName)) {
            return bazelModuleParser.parse(bytes, rel);
        }
        if ("workspace".equalsIgnoreCase(fileName) || "workspace.bazel".equalsIgnoreCase(fileName)) {
            return bazelWorkspaceMavenParser.parse(bytes, rel);
        }
        if (isMavenLockFile(lower)) {
            return mavenLockJsonParser.parse(bytes, rel);
        }
        if (isSyftJson(lower, rel)) {
            return syftJsonParser.parse(bytes, rel);
        }
        if (isCycloneDxJson(lower, rel)) {
            return cycloneDxJsonParser.parse(bytes, rel);
        }
        if ("maven_install.json".equalsIgnoreCase(fileName)) {
            List<ResolvedDependency> merged = new ArrayList<ResolvedDependency>();
            merged.addAll(bazelModuleParser.parse(bytes, rel));
            merged.addAll(mavenLockJsonParser.parse(bytes, rel));
            return merged;
        }
        return Collections.emptyList();
    }

    public String preferredSource(String fileName, String relativePath) {
        String lower = fileName != null ? fileName.toLowerCase(Locale.ROOT) : "";
        if ("gradle.lockfile".equalsIgnoreCase(fileName) || isMavenLockFile(lower)) {
            return "lock";
        }
        if (isSyftJson(lower, relativePath) || isCycloneDxJson(lower, relativePath)) {
            return "sbom";
        }
        return "manifest";
    }

    private static boolean isMavenLockFile(String lower) {
        return "lockfile.json".equals(lower)
                || "dependency-lock.json".equals(lower)
                || "dependencies-lock.json".equals(lower)
                || "pom.lock.json".equals(lower);
    }

    private static boolean isSyftJson(String lower, String relativePath) {
        return lower.contains("syft") && lower.endsWith(".json")
                || "sbom.json".equals(lower)
                || (relativePath != null && relativePath.endsWith("syft.json"));
    }

    private static boolean isCycloneDxJson(String lower, String relativePath) {
        return lower.endsWith(".cdx.json")
                || "bom.json".equals(lower)
                || "cyclonedx.json".equals(lower);
    }
}
