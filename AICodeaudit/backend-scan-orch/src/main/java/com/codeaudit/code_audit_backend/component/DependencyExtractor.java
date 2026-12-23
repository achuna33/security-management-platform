package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

@Service
@RequiredArgsConstructor
@Slf4j
public class DependencyExtractor {

    static final long MAX_ENTRY_BYTES = 256L * 1024L * 1024L;
    // 依赖入包后制品常态 300MB+，总量闸放宽到 2GB（工作量闸，内存由单 entry 上限约束）
    static final long MAX_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;

    private final JavaBuildManifestParser javaBuildManifestParser;
    private final JarManifestDependencyParser jarManifestDependencyParser;
    private final NpmLockParser npmLockParser;
    private final BunLockParser bunLockParser;
    private final PolyglotManifestParser polyglotManifestParser;
    private final PackageJsonParser packageJsonParser;
    private final ComposerJsonParser composerJsonParser;
    private final SyftCliScanner syftCliScanner;
    private final ScaRuntimeConfig scaRuntimeConfig;

    public DependencyExtractionResult extract(Path artifactPath) {
        return extract(artifactPath, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
    }

    DependencyExtractionResult extract(Path artifactPath, long maxEntryBytes, long maxTotalBytes) {
        DependencyExtractionResult result = new DependencyExtractionResult();
        if (artifactPath == null || !Files.exists(artifactPath)) {
            result.getWarnings().add("制品路径不存在");
            return result;
        }
        Map<String, ResolvedDependency> merged = new LinkedHashMap<String, ResolvedDependency>();
        long entryLimit = normalizeReadLimit(maxEntryBytes);
        ReadBudget budget = new ReadBudget(normalizeReadLimit(maxTotalBytes));
        try {
            if (Files.isDirectory(artifactPath)) {
                extractFromDirectory(artifactPath, artifactPath, merged, result, entryLimit, budget);
            } else {
                extractFromFile(artifactPath, merged, result, entryLimit, budget);
            }
            if (scaRuntimeConfig.isSyftEnabled()) {
                mergeDeps(syftCliScanner.scan(artifactPath, result.getWarnings()), merged, "sbom");
            }
        } catch (Exception ex) {
            log.warn("Dependency extraction failed for {}: {}", artifactPath, ex.getMessage());
            result.getWarnings().add("依赖提取失败: " + ex.getMessage());
        }
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>(merged.values());
        int maxPackages = scaRuntimeConfig.getMaxPackages();
        if (deps.size() > maxPackages) {
            result.setTruncated(true);
            result.getWarnings().add("组件数量超过 " + maxPackages + "，已截断");
            deps = new ArrayList<ResolvedDependency>(deps.subList(0, maxPackages));
        }
        result.setDependencies(deps);
        if (deps.isEmpty()) {
            result.getWarnings().add(
                    "未识别到受支持的多语言依赖（Java/Maven、Node、Python、PHP、Go、Rust、Ruby、.NET 等锁文件与 SBOM）");
        }
        return result;
    }

    private void extractFromFile(Path artifactPath, Map<String, ResolvedDependency> merged,
                                 DependencyExtractionResult result,
                                 long maxEntryBytes,
                                 ReadBudget budget) throws IOException {
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(artifactPath)) {
            Path effective = handle.getEffectivePath();
            if (isJavaArchive(effective.getFileName().toString())) {
                try (InputStream in = Files.newInputStream(effective)) {
                    mergeDeps(jarManifestDependencyParser.parseFromArchive(in, effective.getFileName().toString()),
                            merged, "runtime-lib");
                } catch (Exception ex) {
                    result.getWarnings().add("解析 JAR 失败: " + effective.getFileName());
                    log.warn("Failed to parse archive {}: {}", effective, ex.getMessage());
                }
                return;
            }
            try (InputStream in = Files.newInputStream(effective)) {
                extractFromZipStream(in, merged, result, maxEntryBytes, budget);
            }
        }
    }

    private void extractFromDirectory(Path root, Path current, Map<String, ResolvedDependency> merged,
                                      DependencyExtractionResult result,
                                      long maxEntryBytes,
                                      ReadBudget budget) throws IOException {
        ScaExtractionContext context = ScaExtractionContext.forDirectory(root);
        Map<Path, byte[]> files = new LinkedHashMap<Path, byte[]>();
        try (Stream<Path> paths = Files.walk(current)) {
            for (Path path : paths.filter(Files::isRegularFile).toArray(Path[]::new)) {
                String relative = root.relativize(path).toString().replace('\\', '/');
                String fileName = path.getFileName().toString();
                if (!isExtractionCandidate(fileName, relative)) {
                    continue;
                }
                if (shouldSkipArchiveNoise(relative, fileName)) {
                    continue;
                }
                // JAR 本体走流式解析，不计入文本清单的总预算（避免 lib/ 多 JAR 误杀）
                if (isJavaArchive(fileName)) {
                    files.put(path, null);
                    continue;
                }
                byte[] bytes;
                try (InputStream in = Files.newInputStream(path)) {
                    bytes = readEntryBytes(in, relative, maxEntryBytes, budget, true);
                }
                files.put(path, bytes);
                if (ScaExtractionContext.isGradleCatalogFile(relative)) {
                    context.ingestGradleCatalog(bytes);
                }
                if (ScaExtractionContext.isGradleSettingsFile(fileName)) {
                    context.ingestGradleSettings(bytes);
                }
                if (ScaExtractionContext.isGradleBuildFile(fileName)) {
                    context.cacheGradleBuildFile(relative, bytes);
                }
                if (ScaExtractionContext.isCargoTomlFile(fileName)
                        && new String(bytes, java.nio.charset.StandardCharsets.UTF_8).contains("[workspace")) {
                    context.ingestCargoWorkspace(bytes);
                }
            }
        }
        for (Map.Entry<Path, byte[]> item : files.entrySet()) {
            Path path = item.getKey();
            String fileName = path.getFileName().toString();
            String relative = root.relativize(path).toString().replace('\\', '/');
            parseManifestFile(item.getValue(), path, fileName, relative, merged, result, context);
        }
    }

    private void parseManifestFile(
            byte[] bytes,
            Path path,
            String fileName,
            String relative,
            Map<String, ResolvedDependency> merged,
            DependencyExtractionResult result,
            ScaExtractionContext context) throws IOException {
        if (isNpmLockFile(fileName)) {
            mergeDeps(npmLockParser.parse(bytes, relative), merged, "lock");
            return;
        }
        if (isBunLockFile(fileName)) {
            mergeDeps(bunLockParser.parse(bytes, relative), merged, "lock");
            return;
        }
        if ("bun.lockb".equalsIgnoreCase(fileName)) {
            result.getWarnings().add(relative + ": bun.lockb 二进制锁文件暂不支持，请迁移为 bun.lock");
            return;
        }
        // 依赖安装目录内清单按"已安装包自身份"解析（拉取依赖/制品内置依赖的精确版本清单）
        if ("package.json".equalsIgnoreCase(fileName)
                && ScaInstalledPathMatcher.isNodeModulesPath(relative)) {
            mergeDeps(packageJsonParser.parseSelfIdentity(bytes, relative), merged, "installed");
            return;
        }
        if ("composer.json".equalsIgnoreCase(fileName)
                && ScaInstalledPathMatcher.isVendorPath(relative)) {
            mergeDeps(composerJsonParser.parseSelfIdentity(bytes, relative), merged, "installed");
            return;
        }
        if (polyglotManifestParser.handles(fileName)) {
            List<ResolvedDependency> parsed = polyglotManifestParser.parse(bytes, fileName, relative, context);
            if (parsed.isEmpty() && "manifest".equals(polyglotManifestParser.preferredSource(fileName))) {
                result.getWarnings().add(relative + ": 未发现精确版本依赖，请提供 lock 文件");
            }
            mergeDeps(parsed, merged, polyglotManifestParser.preferredSource(fileName));
            return;
        }
        if (isJavaArchive(fileName)) {
            try (InputStream in = Files.newInputStream(path)) {
                mergeDeps(jarManifestDependencyParser.parseFromArchive(in, relative), merged, "runtime-lib");
            } catch (Exception ex) {
                result.getWarnings().add("解析 JAR 失败: " + relative);
            }
            return;
        }
        String preferred = javaBuildManifestParser.preferredSource(fileName, relative);
        mergeDeps(javaBuildManifestParser.parse(bytes, fileName, relative, context), merged, preferred);
    }

    private void extractFromZipStream(InputStream in, Map<String, ResolvedDependency> merged,
                                      DependencyExtractionResult result,
                                      long maxEntryBytes,
                                      ReadBudget budget) throws IOException {
        java.util.LinkedHashMap<String, byte[]> entries = new java.util.LinkedHashMap<String, byte[]>();
        try (ZipInputStream zis = new ZipInputStream(in, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                String fileName = name.contains("/") ? name.substring(name.lastIndexOf('/') + 1) : name;
                if (shouldSkipArchiveNoise(name, fileName)) {
                    zis.closeEntry();
                    continue;
                }
                if (isExtractionCandidate(fileName, name)) {
                    // 归档内 JAR 仅受单条目大小限制，不占用文本清单总预算
                    boolean chargeBudget = !isJavaArchive(fileName);
                    entries.put(name, readEntryBytes(zis, name, maxEntryBytes, budget, chargeBudget));
                }
                zis.closeEntry();
            }
        }
        ScaExtractionContext context = ScaExtractionContext.none();
        for (Map.Entry<String, byte[]> item : entries.entrySet()) {
            String name = item.getKey();
            byte[] value = item.getValue();
            String fileName = name.contains("/") ? name.substring(name.lastIndexOf('/') + 1) : name;
            if (ScaExtractionContext.isGradleCatalogFile(name)) {
                context.ingestGradleCatalog(value);
            }
            if (ScaExtractionContext.isGradleSettingsFile(fileName)) {
                context.ingestGradleSettings(value);
            }
            if (ScaExtractionContext.isGradleBuildFile(fileName)) {
                context.cacheGradleBuildFile(name, value);
            }
            if (ScaExtractionContext.isCargoTomlFile(fileName)
                    && new String(value, java.nio.charset.StandardCharsets.UTF_8).contains("[workspace")) {
                context.ingestCargoWorkspace(value);
            }
        }
        for (Map.Entry<String, byte[]> item : entries.entrySet()) {
            parseZipEntry(item.getKey(), item.getValue(), merged, result, context);
        }
    }

    private void parseZipEntry(
            String name,
            byte[] bytes,
            Map<String, ResolvedDependency> merged,
            DependencyExtractionResult result,
            ScaExtractionContext context) {
        String fileName = name.contains("/") ? name.substring(name.lastIndexOf('/') + 1) : name;
        if (isNpmLockFile(fileName)) {
            mergeDeps(npmLockParser.parse(bytes, name), merged, "lock");
            return;
        }
        if (isBunLockFile(fileName)) {
            mergeDeps(bunLockParser.parse(bytes, name), merged, "lock");
            return;
        }
        if ("bun.lockb".equalsIgnoreCase(fileName)) {
            result.getWarnings().add(name + ": bun.lockb 二进制锁文件暂不支持，请迁移为 bun.lock");
            return;
        }
        // 依赖安装目录内清单按"已安装包自身份"解析（拉取依赖/制品内置依赖的精确版本清单）
        if ("package.json".equalsIgnoreCase(fileName)
                && ScaInstalledPathMatcher.isNodeModulesPath(name)) {
            mergeDeps(packageJsonParser.parseSelfIdentity(bytes, name), merged, "installed");
            return;
        }
        if ("composer.json".equalsIgnoreCase(fileName)
                && ScaInstalledPathMatcher.isVendorPath(name)) {
            mergeDeps(composerJsonParser.parseSelfIdentity(bytes, name), merged, "installed");
            return;
        }
        if (polyglotManifestParser.handles(fileName)) {
            List<ResolvedDependency> parsed = polyglotManifestParser.parse(bytes, fileName, name, context);
            if (parsed.isEmpty() && "manifest".equals(polyglotManifestParser.preferredSource(fileName))) {
                result.getWarnings().add(name + ": 未发现精确版本依赖，请提供 lock 文件");
            }
            mergeDeps(parsed, merged, polyglotManifestParser.preferredSource(fileName));
            return;
        }
        if (isJavaArchive(fileName)) {
            try {
                mergeDeps(jarManifestDependencyParser.parseFromArchive(
                        new java.io.ByteArrayInputStream(bytes), name), merged, "runtime-lib");
            } catch (Exception ex) {
                result.getWarnings().add("解析归档内 JAR 失败: " + name);
            }
            return;
        }
        String preferred = javaBuildManifestParser.preferredSource(fileName, name);
        mergeDeps(javaBuildManifestParser.parse(bytes, fileName, name, context), merged, preferred);
    }

    private static boolean isBunLockFile(String fileName) {
        return "bun.lock".equalsIgnoreCase(fileName);
    }

    private static boolean isNpmLockFile(String fileName) {
        if (!StringUtils.hasText(fileName)) {
            return false;
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        return "package-lock.json".equals(lower) || "npm-shrinkwrap.json".equals(lower);
    }

    private static boolean isJavaArchive(String fileName) {
        if (!StringUtils.hasText(fileName)) {
            return false;
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        return ArchiveTypeUtil.detectByFilename(fileName) != com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat.UNKNOWN
                && (lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")
                || lower.endsWith(".aar"));
    }

    private boolean isExtractionCandidate(String fileName, String relativePath) {
        return ArtifactPathNormalizer.isDependencyManifest(relativePath)
                || ScaExtractionContext.isGradleCatalogFile(relativePath)
                || ScaExtractionContext.isGradleSettingsFile(fileName)
                || ScaExtractionContext.isGradleBuildFile(fileName)
                || ScaExtractionContext.isCargoTomlFile(fileName)
                || isNpmLockFile(fileName)
                || isBunLockFile(fileName)
                || "bun.lockb".equalsIgnoreCase(fileName)
                || polyglotManifestParser.handles(fileName)
                || isJavaArchive(fileName);
    }

    /** 跳过 macOS 资源叉与隐藏垃圾条目，避免 ._asm.jar 等污染组件清单。 */
    static boolean shouldSkipArchiveNoise(String relativePath, String fileName) {
        String path = relativePath != null ? relativePath.replace('\\', '/') : "";
        String name = fileName != null ? fileName : "";
        String lowerPath = path.toLowerCase(Locale.ROOT);
        if (lowerPath.contains("__macosx/") || lowerPath.startsWith("__macosx")) {
            return true;
        }
        return name.startsWith("._");
    }

    private byte[] readEntryBytes(InputStream in,
                                  String entryName,
                                  long maxEntryBytes,
                                  ReadBudget budget,
                                  boolean chargeBudget) throws IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        long total = 0L;
        int read;
        while ((read = in.read(chunk)) != -1) {
            total += read;
            if (total > maxEntryBytes) {
                throw new IOException("dependency entry exceeds max size: " + entryName);
            }
            if (chargeBudget) {
                budget.reserve(read);
            }
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private long normalizeReadLimit(long value) {
        return Math.max(1L, value);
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
                throw new IOException("dependency entries exceed total max size: " + maxBytes);
            }
        }
    }

    private void mergeDeps(List<ResolvedDependency> incoming, Map<String, ResolvedDependency> merged, String preferredSource) {
        for (ResolvedDependency dep : incoming) {
            if (dep == null || !StringUtils.hasText(dep.getPackageName())) {
                continue;
            }
            String key = dep.dedupeKey();
            ResolvedDependency existing = merged.get(key);
            if (existing == null || prefer(dep, existing, preferredSource)) {
                merged.put(key, dep);
            }
        }
    }

    private boolean prefer(ResolvedDependency candidate, ResolvedDependency existing, String preferredSource) {
        int candidateRank = sourceRank(candidate.getResolutionSource(), preferredSource);
        int existingRank = sourceRank(existing.getResolutionSource(), null);
        if (candidateRank > existingRank) {
            return true;
        }
        if ("high".equals(candidate.getResolutionConfidence())
                && !"high".equals(existing.getResolutionConfidence())) {
            return true;
        }
        if (candidate.isVersionResolved() && !existing.isVersionResolved()) {
            return true;
        }
        if (candidate.getPackageName().contains(":") && !existing.getPackageName().contains(":")) {
            return true;
        }
        return false;
    }

    private static int sourceRank(String source, String preferredSource) {
        if (source == null) {
            return 0;
        }
        if ("lock".equals(source)) {
            return 40;
        }
        if ("installed".equals(source)) {
            // 依赖安装目录自身份：安装事实精确，仅次 lock 完整解析树
            return 38;
        }
        if ("sbom".equals(source)) {
            return preferredSource != null && "sbom".equals(preferredSource) ? 35 : 30;
        }
        if ("runtime-lib".equals(source)) {
            return 25;
        }
        if ("manifest".equals(source)) {
            return 10;
        }
        return 5;
    }
}
