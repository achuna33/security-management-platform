package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 从项目目录或本地 {@code ~/.m2/repository} 加载 Maven POM（用于 parent/BOM 静态解析）。
 */
public final class MavenLocalPomResolver {

    private static final int MAX_PARENT_DEPTH = 5;

    private MavenLocalPomResolver() {
    }

    public static int maxParentDepth() {
        return MAX_PARENT_DEPTH;
    }

    public static byte[] resolve(String groupId, String artifactId, String version, Path scanRoot) {
        if (!StringUtils.hasText(groupId) || !StringUtils.hasText(artifactId) || !StringUtils.hasText(version)) {
            return null;
        }
        String rel = toRepositoryPath(groupId, artifactId, version);
        if (scanRoot != null) {
            try {
                Path inProject = scanRoot.resolve(rel).normalize();
                if (Files.isRegularFile(inProject)) {
                    return Files.readAllBytes(inProject);
                }
            } catch (Exception ignored) {
                // fall through
            }
        }
        try {
            String home = System.getProperty("user.home");
            if (!StringUtils.hasText(home)) {
                return null;
            }
            Path m2Path = Paths.get(home, ".m2", "repository", rel).normalize();
            if (Files.isRegularFile(m2Path)) {
                return Files.readAllBytes(m2Path);
            }
        } catch (Exception ignored) {
            return null;
        }
        return null;
    }

    static String toRepositoryPath(String groupId, String artifactId, String version) {
        return groupId.replace('.', '/') + "/" + artifactId + "/" + version.trim()
                + "/" + artifactId + "-" + version.trim() + ".pom";
    }
}
