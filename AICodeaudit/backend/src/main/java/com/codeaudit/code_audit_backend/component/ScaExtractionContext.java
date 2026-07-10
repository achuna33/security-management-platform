package com.codeaudit.code_audit_backend.component;

import lombok.Getter;
import org.springframework.util.StringUtils;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 目录/归档扫描时的跨文件解析上下文（Gradle catalog、Maven parent 等）。
 */
@Getter
public class ScaExtractionContext {

    private static final int MAX_GRADLE_PROJECT_DEPTH = 3;

    private final Path scanRoot;
    private final GradleVersionCatalogRegistry gradleCatalog;
    private final GradleModuleRegistry gradleModules;
    private final CargoWorkspaceRegistry cargoWorkspace;
    private final Map<String, byte[]> gradleBuildFiles;

    private ScaExtractionContext(Path scanRoot) {
        this.scanRoot = scanRoot;
        this.gradleCatalog = new GradleVersionCatalogRegistry();
        this.gradleModules = new GradleModuleRegistry();
        this.cargoWorkspace = new CargoWorkspaceRegistry();
        this.gradleBuildFiles = new HashMap<String, byte[]>();
    }

    public static ScaExtractionContext forDirectory(Path root) {
        return new ScaExtractionContext(root);
    }

    public static ScaExtractionContext none() {
        return new ScaExtractionContext(null);
    }

    public boolean hasScanRoot() {
        return scanRoot != null;
    }

    public int maxGradleProjectDepth() {
        return MAX_GRADLE_PROJECT_DEPTH;
    }

    public void ingestGradleCatalog(byte[] bytes) {
        gradleCatalog.ingest(bytes);
    }

    public void ingestGradleSettings(byte[] bytes) {
        gradleModules.ingest(bytes);
    }

    public void cacheGradleBuildFile(String relativePath, byte[] bytes) {
        if (relativePath == null || bytes == null || bytes.length == 0) {
            return;
        }
        gradleBuildFiles.put(relativePath.replace('\\', '/'), bytes);
    }

    public byte[] findGradleBuildFile(String moduleDirectory) {
        if (!StringUtils.hasText(moduleDirectory)) {
            return null;
        }
        String dir = moduleDirectory.replace('\\', '/');
        byte[] kts = gradleBuildFiles.get(dir + "/build.gradle.kts");
        if (kts != null) {
            return kts;
        }
        return gradleBuildFiles.get(dir + "/build.gradle");
    }

    public void ingestCargoWorkspace(byte[] bytes) {
        cargoWorkspace.ingest(bytes);
    }

    public static boolean isCargoTomlFile(String fileName) {
        return "cargo.toml".equalsIgnoreCase(fileName);
    }

    /** 是否 Gradle version catalog 文件。 */
    public static boolean isGradleCatalogFile(String relativePath) {
        if (relativePath == null) {
            return false;
        }
        String normalized = relativePath.replace('\\', '/').toLowerCase(Locale.ROOT);
        return normalized.endsWith("gradle/libs.versions.toml") || normalized.endsWith("libs.versions.toml");
    }

    public static boolean isGradleSettingsFile(String fileName) {
        if (fileName == null) {
            return false;
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        return "settings.gradle".equals(lower) || "settings.gradle.kts".equals(lower);
    }

    public static boolean isGradleBuildFile(String fileName) {
        if (fileName == null) {
            return false;
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        return "build.gradle".equals(lower) || "build.gradle.kts".equals(lower);
    }
}
