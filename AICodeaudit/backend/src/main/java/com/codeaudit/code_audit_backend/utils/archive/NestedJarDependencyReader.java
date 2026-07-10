package com.codeaudit.code_audit_backend.utils.archive;

import com.codeaudit.code_audit_backend.component.JarFilenameCoordinateParser;
import com.codeaudit.code_audit_backend.component.MavenRepositoryPathParser;
import com.codeaudit.code_audit_backend.component.PackageCoordinateNormalizer;
import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * 递归读取 ZIP/JAR/WAR/EAR 中的 Maven 组件坐标（pom.properties、仓库路径、文件名兜底）。
 */
public final class NestedJarDependencyReader {

    private NestedJarDependencyReader() {
    }

    public static List<ResolvedDependency> collectDependencies(
            InputStream inputStream,
            String sourceLabel,
            int maxUnpackDepth) throws IOException {
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        collectFromZip(inputStream, sourceLabel, 1, Math.max(1, maxUnpackDepth), deduped);
        return new ArrayList<ResolvedDependency>(deduped.values());
    }

    private static void collectFromZip(
            InputStream inputStream,
            String pathPrefix,
            int currentDepth,
            int maxDepth,
            Map<String, ResolvedDependency> deduped) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(inputStream)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                String fullPath = pathPrefix.isEmpty() ? name : pathPrefix + "!" + name;

                if (name.endsWith("pom.properties") && name.contains("META-INF/maven/")) {
                    addFromPomProperties(zis, fullPath, deduped);
                } else if (isNestedArchive(name)) {
                    byte[] nestedBytes = readEntryBytes(zis);
                    tryAddFromJarPath(fullPath, deduped);
                    if (nestedBytes.length > 0 && currentDepth < maxDepth) {
                        collectFromZip(
                                new ByteArrayInputStream(nestedBytes),
                                fullPath,
                                currentDepth + 1,
                                maxDepth,
                                deduped);
                    } else if (nestedBytes.length > 0) {
                        collectPomPropertiesOnly(new ByteArrayInputStream(nestedBytes), fullPath, deduped);
                    }
                }
                zis.closeEntry();
            }
        }
    }

    private static void collectPomPropertiesOnly(
            InputStream inputStream,
            String pathPrefix,
            Map<String, ResolvedDependency> deduped) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(inputStream)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                String fullPath = pathPrefix + "!" + name;
                if (name.endsWith("pom.properties") && name.contains("META-INF/maven/")) {
                    addFromPomProperties(zis, fullPath, deduped);
                }
                zis.closeEntry();
            }
        }
    }

    private static void tryAddFromJarPath(String fullPath, Map<String, ResolvedDependency> deduped) {
        ResolvedDependency fromRepo = MavenRepositoryPathParser.tryParseFromPath(fullPath);
        if (fromRepo != null) {
            putIfBetter(deduped, fromRepo);
            return;
        }
        ResolvedDependency fromName = JarFilenameCoordinateParser.tryParseFromFilename(fullPath);
        if (fromName != null) {
            putIfBetter(deduped, fromName);
        }
    }

    private static void addFromPomProperties(
            InputStream in,
            String entryPath,
            Map<String, ResolvedDependency> deduped) throws IOException {
        Properties props = new Properties();
        props.load(in);
        String groupId = props.getProperty("groupId");
        String artifactId = props.getProperty("artifactId");
        String version = props.getProperty("version");
        String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
        if (coordinate == null || !StringUtils.hasText(version)) {
            return;
        }
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        ResolvedDependency dep = ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(coordinate)
                .version(version.trim())
                .scope("runtime")
                .sourcePath(entryPath)
                .direct(false)
                .versionResolved(!unresolved)
                .resolutionConfidence("high")
                .resolutionSource("runtime-lib")
                .build();
        putIfBetter(deduped, dep);
    }

    private static void putIfBetter(Map<String, ResolvedDependency> deduped, ResolvedDependency dep) {
        String key = dep.dedupeKey();
        ResolvedDependency existing = deduped.get(key);
        if (existing == null || prefer(dep, existing)) {
            deduped.put(key, dep);
        }
    }

    private static boolean prefer(ResolvedDependency candidate, ResolvedDependency existing) {
        if ("high".equals(candidate.getResolutionConfidence())
                && !"high".equals(existing.getResolutionConfidence())) {
            return true;
        }
        if (candidate.getPackageName().contains(":") && !existing.getPackageName().contains(":")) {
            return true;
        }
        return candidate.isVersionResolved() && !existing.isVersionResolved();
    }

    private static boolean isNestedArchive(String name) {
        if (!StringUtils.hasText(name)) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")
                || lower.endsWith(".aar");
    }

    private static byte[] readEntryBytes(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }
}
