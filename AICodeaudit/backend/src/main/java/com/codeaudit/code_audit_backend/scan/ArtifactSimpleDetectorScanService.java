package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import com.codeaudit.code_audit_backend.utils.XmlSqlScanDecider;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveBlacklistMatcher;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

@Service
@Slf4j
@RequiredArgsConstructor
public class ArtifactSimpleDetectorScanService {

    private static final int QUICK_SCAN_PREVIEW_BYTES = 65536;

    private static final String[] DEPENDENCY_BLACKLIST_PREFIXES = new String[] {
            "BOOT-INF/lib/",
            "WEB-INF/lib/",
            "lib/",
            "libs/",
            "target/dependency/",
            ".m2/",
            "node_modules/",
            "vendor/"
    };

    private static final byte[][] JAVA_SQL_HINTS = new byte[][] {
            "${".getBytes(StandardCharsets.US_ASCII),
            "@Select".getBytes(StandardCharsets.US_ASCII),
            "@Insert".getBytes(StandardCharsets.US_ASCII),
            "@Update".getBytes(StandardCharsets.US_ASCII),
            "@Delete".getBytes(StandardCharsets.US_ASCII),
            "SelectProvider".getBytes(StandardCharsets.US_ASCII),
            "executeQuery".getBytes(StandardCharsets.US_ASCII),
            "createQuery".getBytes(StandardCharsets.US_ASCII),
            "createNativeQuery".getBytes(StandardCharsets.US_ASCII),
            "prepareStatement".getBytes(StandardCharsets.US_ASCII),
            "Statement".getBytes(StandardCharsets.US_ASCII),
            "JdbcTemplate".getBytes(StandardCharsets.US_ASCII),
            "NamedParameterJdbcTemplate".getBytes(StandardCharsets.US_ASCII),
            "SqlSession".getBytes(StandardCharsets.US_ASCII),
            " order by ".getBytes(StandardCharsets.US_ASCII),
            " ORDER BY ".getBytes(StandardCharsets.US_ASCII)
    };

    private static final String[] SQL_PRIMARY_KEYWORDS = new String[] {
            "select", "insert", "update", "delete", "drop", "create", "alter", "truncate", "merge", "replace"
    };

    private static final String[] SQL_SECONDARY_KEYWORDS = new String[] {
            "from", "into", "set", "where", "values", "table", "join", "like"
    };

    private static final String[] DYNAMIC_SQL_TOKENS = new String[] {
            " + ", "\"+", "+\"", ".append(", "stringbuilder", "stringbuffer", ".format(", "%s", "%(", " join("
    };

    private final SimpleAuditEngine simpleAuditEngine;
    private final EnvVariableService envVariableService;
    private final ProjectConfigRepository projectConfigRepository;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;
    private final IncrementalSastFilter incrementalSastFilter;
    private final ClassDecompileCacheService classDecompileCacheService;

    @Value("${scan.artifact-detector.parallelism:4}")
    private int detectorParallelism;

    public int scanAndCollect(ScanExecutionContext ctx,
                              Path artifactPath,
                              IncrementalScanPlan incrementalPlan,
                              List<VulnerabilityDTO> sink) throws IOException {
        if (ctx == null || artifactPath == null || sink == null) {
            return 0;
        }
        ProjectConfig projectConfig = ctx.getProjectId() != null
                ? projectConfigRepository.findByProjectId(ctx.getProjectId())
                : null;
        List<String> blackList = loadBlackList(projectConfig);
        Map<String, byte[]> entries = Files.isDirectory(artifactPath)
                ? readDirectoryEntries(artifactPath, blackList)
                : readArchiveEntries(artifactPath.toFile(), callGraphRuntimeConfig.resolvedUnpackMaxDepth(), blackList);

        List<ScanCandidate> candidates = collectCandidates(ctx, entries, incrementalPlan);
        if (candidates.isEmpty()) {
            log.info("[ArtifactSimpleDetector] 无待扫描条目 projectId={} taskId={} totalEntries={}",
                    ctx.getProjectId(), ctx.getTaskId(), entries.size());
            return 0;
        }

        ScanProgressReporter reporter = ctx.getProgressReporter();
        int totalCandidates = candidates.size();
        AtomicInteger processed = new AtomicInteger(0);
        Set<String> fingerprints = ConcurrentHashMap.newKeySet();
        AtomicInteger count = new AtomicInteger(0);

        int parallelism = Math.max(1, Math.min(detectorParallelism, totalCandidates));
        if (parallelism <= 1) {
            for (ScanCandidate candidate : candidates) {
                scanCandidate(ctx, candidate, incrementalPlan, sink, fingerprints, count);
                reportDetectorProgress(reporter, processed.incrementAndGet(), totalCandidates);
            }
        } else {
            ExecutorService pool = Executors.newFixedThreadPool(parallelism);
            try {
                for (final ScanCandidate candidate : candidates) {
                    pool.submit(() -> {
                        scanCandidate(ctx, candidate, incrementalPlan, sink, fingerprints, count);
                        reportDetectorProgress(reporter, processed.incrementAndGet(), totalCandidates);
                    });
                }
            } finally {
                pool.shutdown();
                try {
                    if (!pool.awaitTermination(30, TimeUnit.MINUTES)) {
                        log.warn("[ArtifactSimpleDetector] 扫描线程池等待超时 projectId={} taskId={}",
                                ctx.getProjectId(), ctx.getTaskId());
                        pool.shutdownNow();
                    }
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    pool.shutdownNow();
                }
            }
        }

        int findings = count.get();
        log.info("[ArtifactSimpleDetector] 扫描完成 projectId={} taskId={} entries={} candidates={} findings={}",
                ctx.getProjectId(), ctx.getTaskId(), entries.size(), totalCandidates, findings);
        return findings;
    }

    private void scanCandidate(ScanExecutionContext ctx,
                               ScanCandidate candidate,
                               IncrementalScanPlan incrementalPlan,
                               List<VulnerabilityDTO> sink,
                               Set<String> fingerprints,
                               AtomicInteger count) {
        String code = buildCode(ctx, candidate.entryPath, candidate.bytes);
        if (!StringUtils.hasText(code)) {
            return;
        }
        List<VulnerabilityDTO> results = simpleAuditEngine.auditSqlInjectionOnly(
                code, candidate.language, candidate.entryPath);
        for (VulnerabilityDTO dto : results) {
            normalizeVulnerability(dto, ctx.getProjectId(), candidate.entryPath);
            if (!incrementalSastFilter.vulnerabilityInImpactZone(dto.getFile(), incrementalPlan)) {
                continue;
            }
            if (fingerprints.add(buildFingerprint(dto))) {
                synchronized (sink) {
                    sink.add(dto);
                }
                count.incrementAndGet();
            }
        }
    }

    private void reportDetectorProgress(ScanProgressReporter reporter, int done, int total) {
        if (reporter == null || total <= 0) {
            return;
        }
        int pct = 79 + (int) Math.round(done * 1.0 / total);
        pct = Math.min(80, Math.max(79, pct));
        reporter.update(pct, ScanStage.SAST_SCAN,
                "附加 SQL 注入扫描 " + done + "/" + total);
    }

    private List<ScanCandidate> collectCandidates(ScanExecutionContext ctx,
                                                    Map<String, byte[]> entries,
                                                    IncrementalScanPlan incrementalPlan) {
        Set<String> sourceClassNames = collectJavaSourceClassNames(entries);
        List<ScanCandidate> candidates = new ArrayList<ScanCandidate>();
        for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
            String entryPath = ArtifactPathNormalizer.normalize(entry.getKey());
            if (!StringUtils.hasText(entryPath)) {
                continue;
            }
            String language = detectLanguage(entryPath);
            if (language == null) {
                continue;
            }
            if (shouldSkipClassEntry(entryPath, sourceClassNames)) {
                continue;
            }
            if (incrementalPlan != null && incrementalPlan.isIncremental()
                    && !incrementalSastFilter.vulnerabilityInImpactZone(entryPath, incrementalPlan)) {
                continue;
            }
            byte[] bytes = entry.getValue();
            if (!quickSqlScanHint(entryPath, bytes)) {
                continue;
            }
            candidates.add(new ScanCandidate(entryPath, bytes, language));
        }
        return candidates;
    }

    /** 快速过滤：仅保留可能存在 SQL 注入特征的 java/xml 条目，跳过 .class 反编译。 */
    static boolean quickSqlScanHint(String entryPath, byte[] bytes) {
        if (bytes == null || bytes.length == 0 || entryPath == null) {
            return false;
        }
        String lower = entryPath.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".class")) {
            return false;
        }
        if (lower.endsWith(".xml")) {
            int previewLength = Math.min(bytes.length, QUICK_SCAN_PREVIEW_BYTES);
            String preview = new String(bytes, 0, previewLength, StandardCharsets.UTF_8);
            if (XmlSqlScanDecider.isConfigurationXml(entryPath, preview)) {
                return false;
            }
            if (XmlSqlScanDecider.isLikelySqlMapperXml(entryPath, preview)) {
                return true;
            }
            return false;
        }
        if (lower.endsWith(".java")) {
            if (containsAscii(bytes, "${".getBytes(StandardCharsets.US_ASCII))) {
                return true;
            }
            for (byte[] hint : JAVA_SQL_HINTS) {
                if (containsAscii(bytes, hint)) {
                    return true;
                }
            }
            return looksLikeDynamicSqlJava(bytes);
        }
        return false;
    }

    private static boolean looksLikeDynamicSqlJava(byte[] bytes) {
        int limit = Math.min(bytes.length, QUICK_SCAN_PREVIEW_BYTES);
        String preview = new String(bytes, 0, limit, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
        if (!containsAny(preview, SQL_PRIMARY_KEYWORDS) || !containsAny(preview, SQL_SECONDARY_KEYWORDS)) {
            return false;
        }
        return containsAny(preview, DYNAMIC_SQL_TOKENS);
    }

    private static boolean containsAny(String text, String[] candidates) {
        if (text == null || candidates == null) {
            return false;
        }
        for (String candidate : candidates) {
            if (candidate != null && text.contains(candidate)) {
                return true;
            }
        }
        return false;
    }

    static boolean containsAscii(byte[] haystack, byte[] needle) {
        if (haystack == null || needle == null || needle.length == 0 || haystack.length < needle.length) {
            return false;
        }
        int limit = Math.min(haystack.length, QUICK_SCAN_PREVIEW_BYTES);
        outer:
        for (int i = 0; i <= limit - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private void normalizeVulnerability(VulnerabilityDTO dto, Long projectId, String fallbackFile) {
        if (dto == null) {
            return;
        }
        dto.setProjectId(projectId);
        if (!StringUtils.hasText(dto.getFile())) {
            dto.setFile(fallbackFile);
        } else {
            dto.setFile(ArtifactPathNormalizer.normalize(dto.getFile()));
        }
        if (!StringUtils.hasText(dto.getStatus())) {
            dto.setStatus("open");
        }
        if (dto.getDetectedTime() == null) {
            dto.setDetectedTime(LocalDateTime.now());
        }
        if (dto.getSourceLink() == null) {
            dto.setSourceLink("");
        }
        if (dto.getMethodName() == null) {
            dto.setMethodName("");
        }
        if (dto.getLine() == null) {
            dto.setLine("");
        }
    }

    private String buildFingerprint(VulnerabilityDTO dto) {
        String file = dto.getFile() != null ? dto.getFile() : "";
        String line = dto.getLine() != null ? dto.getLine() : "";
        String type = dto.getType() != null ? dto.getType() : "";
        String desc = dto.getDescription() != null ? dto.getDescription() : "";
        return file + "|" + line + "|" + type + "|" + desc;
    }

    private boolean shouldSkipClassEntry(String entryPath, Set<String> sourceClassNames) {
        if (entryPath == null || !entryPath.toLowerCase(Locale.ROOT).endsWith(".class")) {
            return false;
        }
        String className = CallGraphClassNameResolver.entryToClassName(entryPath);
        return StringUtils.hasText(className) && sourceClassNames.contains(className);
    }

    private Set<String> collectJavaSourceClassNames(Map<String, byte[]> entries) {
        Set<String> result = new HashSet<String>();
        if (entries == null || entries.isEmpty()) {
            return result;
        }
        Map<String, byte[]> normalizedJava = CallGraphArtifactSplit.normalizeJavaSourceKeys(entries);
        for (String key : normalizedJava.keySet()) {
            String className = CallGraphClassNameResolver.entryToClassName(key);
            if (StringUtils.hasText(className)) {
                result.add(className);
            }
        }
        return result;
    }

    private String buildCode(ScanExecutionContext ctx, String path, byte[] bytes) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".class")) {
            String artifactKey = ctx != null && StringUtils.hasText(ctx.getArtifactFilename())
                    ? ctx.getArtifactFilename()
                    : ctx != null ? ctx.getFileUuid() : null;
            String decompiled = classDecompileCacheService.getOrDecompile(artifactKey, path, bytes);
            if (decompiled != null && !decompiled.startsWith("// 反编译失败")) {
                return decompiled;
            }
            return null;
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private String detectLanguage(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".java") || lower.endsWith(".class")) {
            return "java";
        }
        if (lower.endsWith(".xml")) {
            return "xml";
        }
        return null;
    }

    private Map<String, byte[]> readDirectoryEntries(Path root, List<String> blackList) throws IOException {
        Map<String, byte[]> result = new LinkedHashMap<String, byte[]>();
        Files.walk(root).filter(Files::isRegularFile).forEach(path -> {
            try {
                String relative = root.relativize(path).toString().replace('\\', '/');
                if (ArchiveBlacklistMatcher.matches(relative, blackList)) {
                    return;
                }
                String lower = relative.toLowerCase(Locale.ROOT);
                if (!lower.endsWith(".java") && !lower.endsWith(".xml") && !lower.endsWith(".class")) {
                    return;
                }
                result.put(relative, Files.readAllBytes(path));
            } catch (IOException e) {
                log.warn("[ArtifactSimpleDetector] 读取目录条目失败 {}: {}", path, e.getMessage());
            }
        });
        return result;
    }

    private Map<String, byte[]> readArchiveEntries(File archiveFile,
                                                   int maxUnpackDepth,
                                                   List<String> blacklistPrefixes) throws IOException {
        Map<String, byte[]> result = new LinkedHashMap<String, byte[]>();
        int depth = Math.max(1, maxUnpackDepth);
        InputStream in = new FileInputStream(archiveFile);
        try {
            collectEntries(in, "", 1, depth, blacklistPrefixes, result);
        } finally {
            in.close();
        }
        return result;
    }

    private void collectEntries(InputStream inputStream,
                                String pathPrefix,
                                int currentDepth,
                                int maxDepth,
                                List<String> blacklistPrefixes,
                                Map<String, byte[]> result) throws IOException {
        ZipInputStream zis = new ZipInputStream(inputStream);
        try {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().replace('\\', '/');
                if (entry.isDirectory() || !StringUtils.hasText(name)) {
                    zis.closeEntry();
                    continue;
                }
                String fullPath = pathPrefix.isEmpty() ? name : pathPrefix + name;
                if (ArchiveBlacklistMatcher.matches(fullPath, blacklistPrefixes)) {
                    zis.closeEntry();
                    continue;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.endsWith(".java") || lower.endsWith(".xml") || lower.endsWith(".class")) {
                    result.put(fullPath, readEntryBytes(zis));
                } else if ((lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".zip"))
                        && currentDepth < maxDepth) {
                    byte[] nestedBytes = readEntryBytes(zis);
                    if (nestedBytes.length > 0) {
                        collectEntries(new ByteArrayInputStream(nestedBytes),
                                fullPath + "!",
                                currentDepth + 1,
                                maxDepth,
                                blacklistPrefixes,
                                result);
                    }
                }
                zis.closeEntry();
            }
        } finally {
            zis.close();
        }
    }

    private byte[] readEntryBytes(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private List<String> loadBlackList(ProjectConfig projectConfig) {
        List<String> raw = envVariableService.getValueAsList("Unzip_file_blackList");
        List<String> blackList = new ArrayList<String>();
        for (String item : raw) {
            addBlacklistPrefix(blackList, item);
        }

        if (projectConfig != null) {
            addConfiguredBlacklist(blackList, projectConfig.getUnzipFileBlacklist());
            if (!shouldScanDependencies(projectConfig)) {
                for (String prefix : DEPENDENCY_BLACKLIST_PREFIXES) {
                    addBlacklistPrefix(blackList, prefix);
                }
            }
        }
        return blackList;
    }

    private boolean shouldScanDependencies(ProjectConfig projectConfig) {
        return projectConfig != null && Boolean.TRUE.equals(projectConfig.getScanDependencies());
    }

    private void addConfiguredBlacklist(List<String> blackList, String value) {
        if (!StringUtils.hasText(value)) {
            return;
        }
        String[] parts = value.split("[,;\\r\\n]+");
        for (String part : parts) {
            addBlacklistPrefix(blackList, part);
        }
    }

    private void addBlacklistPrefix(List<String> blackList, String value) {
        if (value == null) {
            return;
        }
        String dir = ArchiveBlacklistMatcher.normalizePrefix(value);
        if (dir.isEmpty()) {
            return;
        }
        if (!blackList.contains(dir)) {
            blackList.add(dir);
        }
    }

    private static final class ScanCandidate {
        private final String entryPath;
        private final byte[] bytes;
        private final String language;

        private ScanCandidate(String entryPath, byte[] bytes, String language) {
            this.entryPath = entryPath;
            this.bytes = bytes;
            this.language = language;
        }
    }
}
