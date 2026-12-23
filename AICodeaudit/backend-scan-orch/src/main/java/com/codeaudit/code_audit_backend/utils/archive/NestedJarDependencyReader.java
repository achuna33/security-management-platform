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
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

/**
 * 递归读取 ZIP/JAR/WAR/EAR 中的 Maven 组件坐标（pom.properties、仓库路径、文件名兜底）。
 */
public final class NestedJarDependencyReader {

    static final int MAX_ENTRY_BYTES = 256 * 1024 * 1024;
    // 依赖入包后制品常态 300MB+，总量闸放宽到 2GB（工作量闸，内存由单 entry 上限约束）
    static final long MAX_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;

    private NestedJarDependencyReader() {
    }

    public static List<ResolvedDependency> collectDependencies(
            InputStream inputStream,
            String sourceLabel,
            int maxUnpackDepth) throws IOException {
        return collectDependencies(
                inputStream, sourceLabel, maxUnpackDepth, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
    }

    static List<ResolvedDependency> collectDependencies(
            InputStream inputStream,
            String sourceLabel,
            int maxUnpackDepth,
            int maxEntryBytes,
            long maxTotalBytes) throws IOException {
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        // 解压后的 WEB-INF/lib、BOOT-INF/lib 依赖 JAR：无 pom.properties 时用文件名兜底
        if (looksLikeDependencyJarPath(sourceLabel)) {
            tryAddFromJarPath(sourceLabel, deduped);
        }
        collectFromZip(
                inputStream,
                sourceLabel,
                1,
                Math.max(1, maxUnpackDepth),
                deduped,
                normalizeMaxEntryBytes(maxEntryBytes),
                new ReadBudget(normalizeMaxTotalBytes(maxTotalBytes)));
        return new ArrayList<ResolvedDependency>(deduped.values());
    }

    private static void collectFromZip(
            InputStream inputStream,
            String pathPrefix,
            int currentDepth,
            int maxDepth,
            Map<String, ResolvedDependency> deduped,
            int maxEntryBytes,
            ReadBudget budget) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(inputStream, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                String fullPath = pathPrefix.isEmpty() ? name : pathPrefix + "!" + name;

                if (name.endsWith("pom.properties") && name.contains("META-INF/maven/")) {
                    addFromPomProperties(
                            new ByteArrayInputStream(readEntryBytes(zis, maxEntryBytes, budget)),
                            fullPath,
                            deduped);
                } else if (isRootManifest(name)) {
                    addFromJarManifest(
                            new ByteArrayInputStream(readEntryBytes(zis, maxEntryBytes, budget)),
                            pathPrefix,
                            deduped);
                } else if (isNestedArchive(name)) {
                    if (shouldSkipNestedNoise(name)) {
                        zis.closeEntry();
                        continue;
                    }
                    // 嵌套 JAR 本体不计入总预算（fat JAR 下 BOOT-INF/lib 总大小常超 256MB）；
                    // 仍保留单条目上限防止 zip bomb。坐标来自路径/文件名与内部 pom.properties。
                    byte[] nestedBytes = readEntryBytes(zis, maxEntryBytes, null);
                    tryAddFromJarPath(fullPath, deduped);
                    if (nestedBytes.length > 0 && currentDepth < maxDepth) {
                        collectFromZip(
                                new ByteArrayInputStream(nestedBytes),
                                fullPath,
                                currentDepth + 1,
                                maxDepth,
                                deduped,
                                maxEntryBytes,
                                budget);
                    } else if (nestedBytes.length > 0) {
                        collectPomPropertiesOnly(
                                new ByteArrayInputStream(nestedBytes),
                                fullPath,
                                deduped,
                                maxEntryBytes,
                                budget);
                    }
                }
                zis.closeEntry();
            }
        }
    }

    private static void collectPomPropertiesOnly(
            InputStream inputStream,
            String pathPrefix,
            Map<String, ResolvedDependency> deduped,
            int maxEntryBytes,
            ReadBudget budget) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(inputStream, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                String fullPath = pathPrefix + "!" + name;
                if (name.endsWith("pom.properties") && name.contains("META-INF/maven/")) {
                    addFromPomProperties(
                            new ByteArrayInputStream(readEntryBytes(zis, maxEntryBytes, budget)),
                            fullPath,
                            deduped);
                } else if (isRootManifest(name)) {
                    addFromJarManifest(
                            new ByteArrayInputStream(readEntryBytes(zis, maxEntryBytes, budget)),
                            pathPrefix,
                            deduped);
                }
                zis.closeEntry();
            }
        }
    }

    private static boolean looksLikeDependencyJarPath(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String normalized = path.replace('\\', '/').toLowerCase(Locale.ROOT);
        if (normalized.contains("__macosx/") || normalized.contains("/._")) {
            return false;
        }
        return normalized.contains("/lib/")
                || normalized.contains("!boot-inf/lib/")
                || normalized.contains("!web-inf/lib/")
                || normalized.startsWith("boot-inf/lib/")
                || normalized.startsWith("web-inf/lib/")
                || normalized.contains("/web-inf/lib/")
                || normalized.contains("/boot-inf/lib/");
    }

    private static boolean shouldSkipNestedNoise(String name) {
        if (!StringUtils.hasText(name)) {
            return false;
        }
        String normalized = name.replace('\\', '/');
        String fileName = normalized.contains("/")
                ? normalized.substring(normalized.lastIndexOf('/') + 1)
                : normalized;
        String lower = normalized.toLowerCase(Locale.ROOT);
        return lower.contains("__macosx/") || fileName.startsWith("._");
    }

    private static boolean isRootManifest(String name) {
        return "META-INF/MANIFEST.MF".equalsIgnoreCase(name);
    }

    private static void addFromJarManifest(
            InputStream in,
            String archivePath,
            Map<String, ResolvedDependency> deduped) throws IOException {
        java.util.jar.Manifest manifest = new java.util.jar.Manifest(in);
        java.util.jar.Attributes attrs = manifest.getMainAttributes();
        if (attrs == null) {
            return;
        }
        String version = firstNonBlank(
                attrs.getValue("Implementation-Version"),
                attrs.getValue("Bundle-Version"),
                attrs.getValue("Specification-Version"));
        String artifact = firstNonBlank(
                attrs.getValue("Automatic-Module-Name"),
                attrs.getValue("Bundle-SymbolicName"),
                attrs.getValue("Implementation-Title"),
                attrs.getValue("Bundle-Name"));
        String groupHint = firstNonBlank(
                attrs.getValue("Implementation-Vendor-Id"),
                attrs.getValue("Bundle-SymbolicName"));
        if (!StringUtils.hasText(artifact) && !StringUtils.hasText(version)) {
            return;
        }
        // Implementation-Title 常为展示名（含空格），优先用文件名 artifact
        ResolvedDependency fromName = JarFilenameCoordinateParser.tryParseFromFilename(archivePath);
        if ((!StringUtils.hasText(artifact) || artifact.indexOf(' ') >= 0) && fromName != null) {
            artifact = fromName.getPackageName();
            if (!StringUtils.hasText(version) && StringUtils.hasText(fromName.getVersion())) {
                version = fromName.getVersion();
            }
        }
        if (!StringUtils.hasText(artifact)) {
            return;
        }
        // Bundle-SymbolicName 常为 group.artifact 形式
        String packageName = artifact.trim();
        if (StringUtils.hasText(groupHint)
                && groupHint.contains(".")
                && !packageName.contains(":")
                && groupHint.toLowerCase(Locale.ROOT).endsWith("." + packageName.toLowerCase(Locale.ROOT))) {
            int lastDot = groupHint.lastIndexOf('.');
            String groupId = groupHint.substring(0, lastDot);
            packageName = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, packageName);
            if (packageName == null) {
                packageName = artifact.trim();
            }
        } else if (packageName.contains(".") && !packageName.contains(":")
                && packageName.equals(groupHint)) {
            // Bundle-SymbolicName=javax.activation → 仅作 artifact 名保留
            packageName = packageName.contains(".")
                    ? packageName.substring(packageName.lastIndexOf('.') + 1)
                    : packageName;
        }
        boolean unresolved = !StringUtils.hasText(version)
                || PackageCoordinateNormalizer.isUnresolvedVersion(version);
        ResolvedDependency dep = ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(packageName)
                .version(StringUtils.hasText(version) ? version.trim() : "")
                .scope("runtime")
                .sourcePath(archivePath)
                .direct(false)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence("medium")
                .resolutionSource("runtime-lib")
                .build();
        putIfBetter(deduped, dep);
    }

    private static String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return null;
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
        if (hasHigherConfidenceSameArtifact(deduped, dep)) {
            return;
        }
        removeLowerConfidenceSameArtifact(deduped, dep);
        String key = dep.dedupeKey();
        ResolvedDependency existing = deduped.get(key);
        if (existing == null || prefer(dep, existing)) {
            deduped.put(key, dep);
        }
    }

    private static boolean hasHigherConfidenceSameArtifact(
            Map<String, ResolvedDependency> deduped,
            ResolvedDependency candidate) {
        int candidateRank = confidenceRank(candidate.getResolutionConfidence());
        for (ResolvedDependency existing : deduped.values()) {
            if (confidenceRank(existing.getResolutionConfidence()) > candidateRank
                    && sameArtifactAndVersion(existing, candidate)) {
                return true;
            }
        }
        return false;
    }

    private static void removeLowerConfidenceSameArtifact(
            Map<String, ResolvedDependency> deduped,
            ResolvedDependency candidate) {
        int candidateRank = confidenceRank(candidate.getResolutionConfidence());
        List<String> removeKeys = new ArrayList<String>();
        for (Map.Entry<String, ResolvedDependency> entry : deduped.entrySet()) {
            ResolvedDependency existing = entry.getValue();
            if (confidenceRank(existing.getResolutionConfidence()) < candidateRank
                    && sameArtifactAndVersion(candidate, existing)) {
                removeKeys.add(entry.getKey());
            }
        }
        for (String key : removeKeys) {
            deduped.remove(key);
        }
    }

    private static boolean sameArtifactAndVersion(ResolvedDependency high, ResolvedDependency low) {
        if (high == null || low == null) {
            return false;
        }
        if (!artifactId(high.getPackageName()).equals(artifactId(low.getPackageName()))) {
            return false;
        }
        String hv = safe(high.getVersion());
        String lv = safe(low.getVersion());
        // 无版本与有版本的同名 artifact 视为同一制品，避免重复入库
        if (!StringUtils.hasText(hv) || !StringUtils.hasText(lv)) {
            return true;
        }
        return hv.equals(lv);
    }

    private static String artifactId(String packageName) {
        String value = safe(packageName);
        int colon = value.lastIndexOf(':');
        return (colon >= 0 ? value.substring(colon + 1) : value).toLowerCase(Locale.ROOT);
    }

    private static String safe(String value) {
        return value != null ? value.trim() : "";
    }

    private static boolean prefer(ResolvedDependency candidate, ResolvedDependency existing) {
        int candidateRank = confidenceRank(candidate.getResolutionConfidence());
        int existingRank = confidenceRank(existing.getResolutionConfidence());
        if (candidateRank > existingRank) {
            return true;
        }
        if (candidateRank < existingRank) {
            return false;
        }
        if (candidate.getPackageName().contains(":") && !existing.getPackageName().contains(":")) {
            return true;
        }
        return candidate.isVersionResolved() && !existing.isVersionResolved();
    }

    private static int confidenceRank(String confidence) {
        if ("high".equals(confidence)) {
            return 3;
        }
        if ("medium".equals(confidence)) {
            return 2;
        }
        if ("low".equals(confidence)) {
            return 1;
        }
        return 0;
    }

    private static boolean isNestedArchive(String name) {
        if (!StringUtils.hasText(name)) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")
                || lower.endsWith(".aar");
    }

    private static byte[] readEntryBytes(InputStream in,
                                         int maxEntryBytes,
                                         ReadBudget budget) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(chunk)) != -1) {
            total += read;
            if (total > maxEntryBytes) {
                throw new IOException("dependency archive entry exceeds max size: " + maxEntryBytes);
            }
            if (budget != null) {
                budget.reserve(read);
            }
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private static int normalizeMaxEntryBytes(int maxEntryBytes) {
        return Math.max(1, maxEntryBytes);
    }

    private static long normalizeMaxTotalBytes(long maxTotalBytes) {
        return Math.max(1L, maxTotalBytes);
    }

    private static final class ReadBudget {
        private final long maxBytes;
        private long consumedBytes;

        private ReadBudget(long maxBytes) {
            this.maxBytes = maxBytes;
        }

        private void reserve(int bytes) throws IOException {
            consumedBytes += bytes;
            if (consumedBytes > maxBytes) {
                throw new IOException("dependency archive entries exceed total max size: " + maxBytes);
            }
        }
    }
}
