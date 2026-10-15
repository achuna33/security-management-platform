package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.code_audit_backend.utils.XmlSqlScanDecider;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveBlacklistMatcher;
import com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher;
import com.codeaudit.code_audit_backend.utils.archive.DependencyPatternMatcher;
import com.codeaudit.code_audit_backend.utils.archive.DependencyScanFilter;
import com.codeaudit.code_audit_backend.utils.archive.DependencyScanModes;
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
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.Iterator;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.stream.Stream;

@Service
@Slf4j
@RequiredArgsConstructor
public class ArtifactSimpleDetectorScanService {

    private static final long DEFAULT_MAX_TEXT_CHARS = 4L * 1024L * 1024L;
    private static final double DEFAULT_MEMORY_PRESSURE_THRESHOLD = 0.85D;
    static final long MAX_ENTRY_BYTES = 100L * 1024L * 1024L;
    // 依赖入包后制品常态 300MB+，总量闸放宽到 2GB（工作量闸，内存由单 entry 上限约束）
    static final long MAX_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;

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

    private static final byte[][] GO_SQL_HINTS = new byte[][] {
            "database/sql".getBytes(StandardCharsets.US_ASCII),
            ".Query(".getBytes(StandardCharsets.US_ASCII),
            ".QueryContext(".getBytes(StandardCharsets.US_ASCII),
            ".QueryRow(".getBytes(StandardCharsets.US_ASCII),
            ".QueryRowContext(".getBytes(StandardCharsets.US_ASCII),
            ".Exec(".getBytes(StandardCharsets.US_ASCII),
            ".ExecContext(".getBytes(StandardCharsets.US_ASCII),
            "fmt.Sprintf(".getBytes(StandardCharsets.US_ASCII),
            "strings.Builder".getBytes(StandardCharsets.US_ASCII)
    };

    private static final String[] GO_SOURCE_TOKENS = new String[] {
            ".url.query().get(",
            ".formvalue(",
            ".postformvalue(",
            ".pathvalue(",
            ".query(",
            ".defaultquery(",
            ".param(",
            ".postform(",
            ".getheader(",
            ".cookie("
    };

    private static final String[] GO_COMMAND_TOKENS = new String[] {
            "os/exec",
            "exec.command(",
            "exec.commandcontext("
    };

    private static final String[] GO_PATH_TOKENS = new String[] {
            "os.readfile(",
            "ioutil.readfile(",
            "os.open(",
            "os.openfile(",
            "os.stat(",
            "os.lstat(",
            "http.servefile("
    };

    private static final String[] GO_SSRF_TOKENS = new String[] {
            "http.get(",
            "http.post(",
            "http.postform(",
            "http.head(",
            "http.newrequest(",
            "http.newrequestwithcontext(",
            ".do("
    };

    private static final String[] GO_INSECURE_TLS_TOKENS = new String[] {
            "insecureskipverify"
    };

    private static final String[] GO_HARDCODED_CREDENTIAL_TOKENS = new String[] {
            "password",
            "passwd",
            "secret",
            "token",
            "apikey",
            "api_key",
            "accesskey",
            "access_key",
            "privatekey",
            "private_key",
            "credential",
            "akia",
            "asia",
            "-----begin "
    };

    private static final String[] GO_WEAK_CRYPTO_TOKENS = new String[] {
            "crypto/md5",
            "crypto/sha1",
            "crypto/des",
            "crypto/rc4",
            "md5.",
            "sha1.",
            "des.newcipher(",
            "des.newtripledescipher(",
            "rc4.newcipher("
    };

    private static final String[] GO_WEAK_RANDOM_TOKENS = new String[] {
            "\"math/rand\"",
            " rand.",
            "\trand.",
            "mrand."
    };

    private static final String[] GO_JWT_TOKENS = new String[] {
            "github.com/golang-jwt/jwt",
            "github.com/dgrijalva/jwt-go",
            ".parsewithclaims(",
            ".parse(",
            "signingmethodnone"
    };

    private static final String[] GO_AUTH_FAILURE_RESPONSE_TOKENS = new String[] {
            "http.error(",
            ".writeheader(",
            ".json(",
            ".string(",
            ".nocontent("
    };

    private static final String[] GO_AUTH_FAILURE_STATUS_TOKENS = new String[] {
            "401",
            "403",
            "statusunauthorized",
            "statusforbidden"
    };

    private static final String[] GO_NEXT_HANDLER_TOKENS = new String[] {
            "next.servehttp(",
            "next(",
            ".next("
    };

    private static final String[] PHP_SECURITY_HINTS = new String[] {
            "$_get",
            "$_post",
            "$_request",
            "$_cookie",
            "$_files",
            "php://input",
            "->input(",
            "request()->",
            "input(",
            "->param(",
            "mysqli_query(",
            "db::select(",
            "db::raw(",
            "db::query(",
            "whereraw(",
            "selectraw(",
            "system(",
            "shell_exec(",
            "eval(",
            "unserialize(",
            "include ",
            "require ",
            "{!!"
    };

    private final SimpleAuditEngine simpleAuditEngine;
    private final EnvVariableService envVariableService;
    private final ComponentIgnoreRuleService componentIgnoreRuleService;
    private final ProjectConfigRepository projectConfigRepository;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;
    private final IncrementalSastFilter incrementalSastFilter;
    private final ClassDecompileCacheService classDecompileCacheService;
    private final ScanStageExecutorService scanStageExecutorService;

    @Value("${scan.artifact-detector.parallelism:4}")
    private int detectorParallelism;

    @Value("${scan.artifact-detector.max-entry-bytes:104857600}")
    private long detectorMaxEntryBytes = MAX_ENTRY_BYTES;

    @Value("${scan.artifact-detector.max-total-bytes:268435456}")
    private long detectorMaxTotalBytes = MAX_TOTAL_BYTES;

    @Value("${scan.artifact-detector.max-text-chars:4194304}")
    private long detectorMaxTextChars = DEFAULT_MAX_TEXT_CHARS;

    @Value("${scan.artifact-detector.memory-guard-enabled:true}")
    private boolean detectorMemoryGuardEnabled = true;

    @Value("${scan.artifact-detector.memory-pressure-threshold:0.85}")
    private double detectorMemoryPressureThreshold = DEFAULT_MEMORY_PRESSURE_THRESHOLD;

    public int scanAndCollect(ScanExecutionContext ctx,
                              Path artifactPath,
                              IncrementalScanPlan incrementalPlan,
                              List<VulnerabilityDTO> sink) throws IOException {
        return scanAndCollectDetailed(ctx, artifactPath, incrementalPlan, sink).getFindingCount();
    }

    int scanAndCollect(ScanExecutionContext ctx,
                       Path artifactPath,
                       IncrementalScanPlan incrementalPlan,
                       List<VulnerabilityDTO> sink,
                       long maxEntryBytes,
                       long maxTotalBytes) throws IOException {
        return scanAndCollectDetailed(
                ctx, artifactPath, incrementalPlan, sink, maxEntryBytes, maxTotalBytes).getFindingCount();
    }

    public ArtifactDetectorScanResult scanAndCollectDetailed(ScanExecutionContext ctx,
                                                              Path artifactPath,
                                                              IncrementalScanPlan incrementalPlan,
                                                              List<VulnerabilityDTO> sink) throws IOException {
        return scanAndCollectDetailed(
                ctx, artifactPath, incrementalPlan, sink, detectorMaxEntryBytes, detectorMaxTotalBytes);
    }

    ArtifactDetectorScanResult scanAndCollectDetailed(ScanExecutionContext ctx,
                                                       Path artifactPath,
                                                       IncrementalScanPlan incrementalPlan,
                                                       List<VulnerabilityDTO> sink,
                                                       long maxEntryBytes,
                                                       long maxTotalBytes) throws IOException {
        try {
            return scanAndCollectDetailedInternal(
                    ctx, artifactPath, incrementalPlan, sink,
                    maxEntryBytes, maxTotalBytes, detectorMaxTextChars);
        } catch (OutOfMemoryError oom) {
            log.error("[ArtifactSimpleDetector] 内存不足，附加检测器降级 projectId={} taskId={}",
                    ctx != null ? ctx.getProjectId() : null,
                    ctx != null ? ctx.getTaskId() : null, oom);
            ScanStats stats = new ScanStats();
            stats.skip(SkipReason.MEMORY_PRESSURE,
                    artifactPath != null ? artifactPath.toString() : "artifact");
            return stats.toResult(0);
        }
    }

    ArtifactDetectorScanResult scanAndCollectDetailed(ScanExecutionContext ctx,
                                                       Path artifactPath,
                                                       IncrementalScanPlan incrementalPlan,
                                                       List<VulnerabilityDTO> sink,
                                                       long maxEntryBytes,
                                                       long maxTotalBytes,
                                                       long maxTextChars) throws IOException {
        try {
            return scanAndCollectDetailedInternal(
                    ctx, artifactPath, incrementalPlan, sink,
                    maxEntryBytes, maxTotalBytes, maxTextChars);
        } catch (OutOfMemoryError oom) {
            log.error("[ArtifactSimpleDetector] 内存不足，附加检测器降级 projectId={} taskId={}",
                    ctx != null ? ctx.getProjectId() : null,
                    ctx != null ? ctx.getTaskId() : null, oom);
            ScanStats stats = new ScanStats();
            stats.skip(SkipReason.MEMORY_PRESSURE,
                    artifactPath != null ? artifactPath.toString() : "artifact");
            return stats.toResult(0);
        }
    }

    private ArtifactDetectorScanResult scanAndCollectDetailedInternal(ScanExecutionContext ctx,
                                                                        Path artifactPath,
                                                                        IncrementalScanPlan incrementalPlan,
                                                                        List<VulnerabilityDTO> sink,
                                                                        long maxEntryBytes,
                                                                        long maxTotalBytes,
                                                                        long maxTextChars) throws IOException {
        if (ctx == null || artifactPath == null || sink == null) {
            return ArtifactDetectorScanResult.empty();
        }
        ScanStats stats = new ScanStats();
        ProjectConfig projectConfig = ctx.getProjectId() != null
                ? projectConfigRepository.findByProjectId(ctx.getProjectId())
                : null;
        boolean includeDependencyCode = DependencyScanPolicy.includesDependencyCode(
                ctx.getScanOptions(), projectConfig);
        List<String> blackList = loadBlackList(projectConfig, ctx.getScanOptions(), includeDependencyCode);
        final DependencyScanFilter dependencyScanFilter = loadDependencyScanFilter(projectConfig);
        final boolean isDirectory = Files.isDirectory(artifactPath);
        final int archiveDepth = DependencyScanPolicy.effectiveArchiveDepth(
                callGraphRuntimeConfig.resolvedUnpackMaxDepth(), includeDependencyCode);
        final long textLimit = normalizeLimit(maxTextChars);

        // ── 第一遍（流式）：只收集 .java 的类名，用于判定 .class 是否被源码遮蔽。
        // 只保留字符串，不保留任何字节；ScanStats 在第二遍统计，此处传入丢弃用的实例避免重复计数。
        final Set<String> sourceClassNames = new HashSet<String>();
        ScanStats discardedStats = new ScanStats();
        EntrySink classNameCollector = new EntrySink() {
            @Override
            public void accept(String path, byte[] bytes) {
                if (!path.toLowerCase(Locale.ROOT).endsWith(".java")) {
                    return;
                }
                String normalizedKey = CallGraphClassNameResolver.javaMapKey(path);
                if (normalizedKey.isEmpty()) {
                    return;
                }
                String className = CallGraphClassNameResolver.entryToClassName(normalizedKey);
                if (StringUtils.hasText(className)) {
                    sourceClassNames.add(className);
                }
            }
        };
        if (isDirectory) {
            streamDirectoryEntries(artifactPath, blackList, dependencyScanFilter, includeDependencyCode,
                    maxEntryBytes, maxTotalBytes, discardedStats, classNameCollector);
        } else {
            streamArchiveEntries(artifactPath.toFile(), archiveDepth, blackList, dependencyScanFilter,
                    includeDependencyCode, maxEntryBytes, maxTotalBytes, discardedStats, classNameCollector);
        }

        // ── 第二遍（流式）：逐条目建 candidate 并立即送检，处理完即释放。
        ScanProgressReporter reporter = ctx.getProgressReporter();
        final Set<String> fingerprints = ConcurrentHashMap.newKeySet();
        final AtomicInteger count = new AtomicInteger(0);
        final AtomicInteger processed = new AtomicInteger(0);
        final AtomicInteger candidateCount = new AtomicInteger(0);
        final int parallelism = Math.max(1, detectorParallelism);

        // 有界队列形成背压：生产（解压）快于消费（检测）时阻塞生产者，候选不会堆积
        final java.util.concurrent.BlockingQueue<ScanCandidate> queue =
                new java.util.concurrent.ArrayBlockingQueue<ScanCandidate>(Math.max(4, parallelism * 4));
        final ScanCandidate poison = new ScanCandidate(null, null, null, null, false, false);
        final java.util.concurrent.ExecutorService consumers =
                java.util.concurrent.Executors.newFixedThreadPool(parallelism);
        final java.util.concurrent.atomic.AtomicReference<RuntimeException> consumerError =
                new java.util.concurrent.atomic.AtomicReference<RuntimeException>();

        for (int i = 0; i < parallelism; i++) {
            consumers.submit(MdcUtils.wrap(new Runnable() {
                @Override
                public void run() {
                    while (true) {
                        ScanCandidate candidate;
                        try {
                            candidate = queue.take();
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            return;
                        }
                        if (candidate == poison) {
                            return;
                        }
                        try {
                            scanCandidate(ctx, candidate, incrementalPlan, sink, fingerprints, count, stats);
                        } catch (RuntimeException runtime) {
                            log.warn("[ArtifactSimpleDetector] 候选扫描失败 projectId={} taskId={} file={} msg={}",
                                    ctx.getProjectId(), ctx.getTaskId(), candidate.entryPath,
                                    runtime.getMessage(), runtime);
                            consumerError.compareAndSet(null, runtime);
                        } finally {
                            reportDetectorProgress(reporter, processed.incrementAndGet(), candidateCount.get());
                        }
                    }
                }
            }));
        }

        EntrySink scanningSink = new EntrySink() {
            @Override
            public void accept(String path, byte[] bytes) {
                ScanCandidate candidate = buildCandidate(
                        ctx, path, bytes, sourceClassNames, incrementalPlan, stats, textLimit);
                if (candidate == null) {
                    return;
                }
                candidateCount.incrementAndGet();
                try {
                    queue.put(candidate);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("候选入队被中断", ie);
                }
            }
        };

        try {
            if (isDirectory) {
                streamDirectoryEntries(artifactPath, blackList, dependencyScanFilter, includeDependencyCode,
                        maxEntryBytes, maxTotalBytes, stats, scanningSink);
            } else {
                streamArchiveEntries(artifactPath.toFile(), archiveDepth, blackList, dependencyScanFilter,
                        includeDependencyCode, maxEntryBytes, maxTotalBytes, stats, scanningSink);
            }
        } finally {
            for (int i = 0; i < parallelism; i++) {
                try {
                    queue.put(poison);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            consumers.shutdown();
            try {
                if (!consumers.awaitTermination(30, java.util.concurrent.TimeUnit.MINUTES)) {
                    log.warn("[ArtifactSimpleDetector] 扫描线程池等待超时 projectId={} taskId={}",
                            ctx.getProjectId(), ctx.getTaskId());
                    consumers.shutdownNow();
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                consumers.shutdownNow();
            }
        }

        stats.candidateEntries.set(candidateCount.get());
        if (candidateCount.get() == 0) {
            ArtifactDetectorScanResult emptyResult = stats.toResult(0);
            log.info("[ArtifactSimpleDetector] 无待扫描条目 projectId={} taskId={} totalEntries={} skipped={}",
                    ctx.getProjectId(), ctx.getTaskId(), stats.totalEntries.get(),
                    emptyResult.getSkippedByReason());
            return emptyResult;
        }

        int findings = count.get();
        ArtifactDetectorScanResult detailed = stats.toResult(findings);
        log.info("[ArtifactSimpleDetector] 扫描完成 projectId={} taskId={} entries={} loaded={} candidates={} "
                        + "scanned={} source={} class={} dependencies={} findings={} skipped={} charsets={}",
                ctx.getProjectId(), ctx.getTaskId(), detailed.getTotalEntryCount(),
                detailed.getLoadedEntryCount(), detailed.getCandidateEntryCount(),
                detailed.getScannedEntryCount(), detailed.getSourceEntryCount(),
                detailed.getDecompiledClassEntryCount(), detailed.getDependencyEntryCount(),
                findings, detailed.getSkippedByReason(), detailed.getDecodedByCharset());
        return detailed;
    }

    private void scanCandidate(ScanExecutionContext ctx,
                               ScanCandidate candidate,
                               IncrementalScanPlan incrementalPlan,
                               List<VulnerabilityDTO> sink,
                               Set<String> fingerprints,
                               AtomicInteger count,
                               ScanStats stats) {
        String code = candidate.code;
        if (candidate.classEntry) {
            code = buildClassCode(ctx, candidate.entryPath, candidate.bytes);
            if (!StringUtils.hasText(code)) {
                stats.skip(SkipReason.DECOMPILE_FAILED, candidate.entryPath);
                return;
            }
            stats.decompiledClassEntries.incrementAndGet();
        } else {
            stats.sourceEntries.incrementAndGet();
        }
        if (!StringUtils.hasText(code)) {
            stats.skip(SkipReason.EMPTY_SOURCE, candidate.entryPath);
            return;
        }
        stats.scannedEntries.incrementAndGet();
        if (candidate.dependencyEntry) {
            stats.dependencyEntries.incrementAndGet();
        }
        List<VulnerabilityDTO> results = simpleAuditEngine.auditArtifactSecurityRules(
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
                "附加安全规则扫描 " + done + "/" + total);
    }

    /**
     * 单条目 → 候选（内存优化阶段 2）。
     *
     * <p>逻辑逐行取自原 {@link #collectCandidates} 的循环体，保持过滤顺序与 skip 归因完全一致；
     * 区别仅在于一次只处理一个条目，处理完调用方即可释放该条目的字节。
     *
     * @return 不需扫描时返回 {@code null}（已在 stats 中记录 skip 原因）
     */
    private ScanCandidate buildCandidate(ScanExecutionContext ctx,
                                         String rawKey,
                                         byte[] bytes,
                                         Set<String> sourceClassNames,
                                         IncrementalScanPlan incrementalPlan,
                                         ScanStats stats,
                                         long maxTextChars) {
        String detectorPath = normalizeDetectorFilePath(rawKey);
        String entryPath = ArtifactPathNormalizer.normalize(rawKey);
        if (!StringUtils.hasText(entryPath)) {
            stats.skip(SkipReason.INVALID_PATH, rawKey);
            return null;
        }
        String language = detectLanguage(entryPath);
        if (language == null) {
            stats.skip(SkipReason.UNSUPPORTED_EXTENSION, entryPath);
            return null;
        }
        if (!simpleAuditEngine.supportsArtifactSecurityRules(language, entryPath)) {
            stats.skip(SkipReason.NO_DETECTOR_CAPABILITY, entryPath);
            return null;
        }
        if (shouldSkipClassEntry(entryPath, sourceClassNames)) {
            stats.skip(SkipReason.CLASS_SHADOWED_BY_SOURCE, entryPath);
            return null;
        }
        if (incrementalPlan != null && incrementalPlan.isIncremental()
                && !incrementalSastFilter.vulnerabilityInImpactZone(entryPath, incrementalPlan)) {
            stats.skip(SkipReason.OUTSIDE_INCREMENTAL_SCOPE, entryPath);
            return null;
        }
        boolean classEntry = entryPath.toLowerCase(Locale.ROOT).endsWith(".class");
        if (classEntry) {
            return new ScanCandidate(
                    detectorPath, bytes, null, language, true, isDependencyEntry(rawKey));
        }
        if (isTextTooLarge(bytes, maxTextChars)) {
            stats.skip(SkipReason.TEXT_SIZE_LIMIT_EXCEEDED, entryPath);
            return null;
        }
        DecodedText decoded = decodeText(bytes);
        if (decoded == null) {
            stats.skip(SkipReason.DECODE_FAILED, entryPath);
            return null;
        }
        stats.recordCharset(decoded.charsetName);
        if ("xml".equals(language)) {
            if (XmlSqlScanDecider.isConfigurationXml(entryPath, decoded.text)
                    || !XmlSqlScanDecider.isLikelySqlMapperXml(entryPath, decoded.text)) {
                stats.skip(SkipReason.NO_DETECTOR_HINT, entryPath);
                return null;
            }
        }
        return new ScanCandidate(
                detectorPath, null, decoded.text, language, false, isDependencyEntry(rawKey));
    }

    private List<ScanCandidate> collectCandidates(ScanExecutionContext ctx,
                                                   Map<String, byte[]> entries,
                                                   IncrementalScanPlan incrementalPlan,
                                                   ScanStats stats,
                                                   long maxTextChars) {
        Set<String> sourceClassNames = collectJavaSourceClassNames(entries);
        List<ScanCandidate> candidates = new ArrayList<ScanCandidate>();
        for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
            String detectorPath = normalizeDetectorFilePath(entry.getKey());
            String entryPath = ArtifactPathNormalizer.normalize(entry.getKey());
            if (!StringUtils.hasText(entryPath)) {
                stats.skip(SkipReason.INVALID_PATH, entry.getKey());
                continue;
            }
            String language = detectLanguage(entryPath);
            if (language == null) {
                stats.skip(SkipReason.UNSUPPORTED_EXTENSION, entryPath);
                continue;
            }
            if (!simpleAuditEngine.supportsArtifactSecurityRules(language, entryPath)) {
                stats.skip(SkipReason.NO_DETECTOR_CAPABILITY, entryPath);
                continue;
            }
            if (shouldSkipClassEntry(entryPath, sourceClassNames)) {
                stats.skip(SkipReason.CLASS_SHADOWED_BY_SOURCE, entryPath);
                continue;
            }
            if (incrementalPlan != null && incrementalPlan.isIncremental()
                    && !incrementalSastFilter.vulnerabilityInImpactZone(entryPath, incrementalPlan)) {
                stats.skip(SkipReason.OUTSIDE_INCREMENTAL_SCOPE, entryPath);
                continue;
            }
            byte[] bytes = entry.getValue();
            boolean classEntry = entryPath.toLowerCase(Locale.ROOT).endsWith(".class");
            if (classEntry) {
                candidates.add(new ScanCandidate(
                        detectorPath, bytes, null, language, true, isDependencyEntry(entry.getKey())));
                continue;
            }
            if (isTextTooLarge(bytes, maxTextChars)) {
                stats.skip(SkipReason.TEXT_SIZE_LIMIT_EXCEEDED, entryPath);
                continue;
            }
            DecodedText decoded = decodeText(bytes);
            if (decoded == null) {
                stats.skip(SkipReason.DECODE_FAILED, entryPath);
                continue;
            }
            stats.recordCharset(decoded.charsetName);
            if ("xml".equals(language)) {
                if (XmlSqlScanDecider.isConfigurationXml(entryPath, decoded.text)
                        || !XmlSqlScanDecider.isLikelySqlMapperXml(entryPath, decoded.text)) {
                    stats.skip(SkipReason.NO_DETECTOR_HINT, entryPath);
                    continue;
                }
            }
            candidates.add(new ScanCandidate(
                    detectorPath, null, decoded.text, language, false, isDependencyEntry(entry.getKey())));
        }
        return candidates;
    }

    /**
     * Legacy prefilter retained for compatibility tests and callers. It scans
     * the complete byte array; production dispatch no longer depends on this
     * heuristic for source files.
     */
    static boolean quickSqlScanHint(String entryPath, byte[] bytes) {
        if (bytes == null || bytes.length == 0 || entryPath == null) {
            return false;
        }
        String lower = entryPath.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".class")) {
            return false;
        }
        if (lower.endsWith(".xml")) {
            DecodedText decoded = decodeText(bytes);
            if (decoded == null || XmlSqlScanDecider.isConfigurationXml(entryPath, decoded.text)) {
                return false;
            }
            if (XmlSqlScanDecider.isLikelySqlMapperXml(entryPath, decoded.text)) {
                return true;
            }
            return false;
        }
        if (lower.endsWith(".java")) {
            for (byte[] hint : JAVA_SQL_HINTS) {
                if (containsAscii(bytes, hint)) {
                    return true;
                }
            }
            return looksLikeDynamicSqlJava(bytes);
        }
        if (lower.endsWith(".go")) {
            return looksLikeDynamicSqlGo(bytes)
                    || looksLikeCommandInjectionGo(bytes)
                    || looksLikePathTraversalGo(bytes)
                    || looksLikeSsrfGo(bytes)
                    || looksLikeInsecureTlsGo(bytes)
                    || looksLikeHardcodedCredentialGo(bytes)
                    || looksLikeWeakCryptoOrRandomGo(bytes)
                    || looksLikeJwtAuthMisuseGo(bytes)
                    || looksLikeAuthMiddlewareBypassGo(bytes);
        }
        if (lower.endsWith(".php")) {
            return looksLikePhpSecurityCandidate(bytes);
        }
        return false;
    }

    private static boolean looksLikeDynamicSqlJava(byte[] bytes) {
        String preview = decodeForHint(bytes);
        if (!containsAny(preview, SQL_PRIMARY_KEYWORDS) || !containsAny(preview, SQL_SECONDARY_KEYWORDS)) {
            return false;
        }
        return containsAny(preview, DYNAMIC_SQL_TOKENS);
    }

    private static boolean looksLikeDynamicSqlGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        for (byte[] hint : GO_SQL_HINTS) {
            if (containsAscii(bytes, hint)) {
                return true;
            }
        }
        String lower = preview;
        if (!containsAny(lower, SQL_PRIMARY_KEYWORDS) || !containsAny(lower, SQL_SECONDARY_KEYWORDS)) {
            return false;
        }
        return lower.contains("fmt.sprintf(")
                || lower.contains(" + ")
                || lower.contains(".query(")
                || lower.contains(".exec(")
                || lower.contains(".queryrow(");
    }

    private static boolean looksLikeCommandInjectionGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        return containsAny(preview, GO_COMMAND_TOKENS) && containsAny(preview, GO_SOURCE_TOKENS);
    }

    private static boolean looksLikePathTraversalGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        return containsAny(preview, GO_PATH_TOKENS) && containsAny(preview, GO_SOURCE_TOKENS);
    }

    private static boolean looksLikeSsrfGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        return containsAny(preview, GO_SSRF_TOKENS) && containsAny(preview, GO_SOURCE_TOKENS);
    }

    private static boolean looksLikeInsecureTlsGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        return containsAny(preview, GO_INSECURE_TLS_TOKENS) && preview.contains("true");
    }

    private static boolean looksLikeHardcodedCredentialGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        return containsAny(preview, GO_HARDCODED_CREDENTIAL_TOKENS)
                && (preview.contains("=\"") || preview.contains("= \"")
                || preview.contains(":\"") || preview.contains(": \"")
                || preview.contains("`"));
    }

    private static boolean looksLikeWeakCryptoOrRandomGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        if (containsAny(preview, GO_WEAK_CRYPTO_TOKENS)) {
            return true;
        }
        return containsAny(preview, GO_WEAK_RANDOM_TOKENS)
                && (preview.contains("token") || preview.contains("session")
                || preview.contains("secret") || preview.contains("nonce")
                || preview.contains("otp") || preview.contains("csrf")
                || preview.contains("password") || preview.contains("api_key")
                || preview.contains("apikey"));
    }

    private static boolean looksLikeJwtAuthMisuseGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        return containsAny(preview, GO_JWT_TOKENS)
                && (preview.contains(".parse(")
                || preview.contains(".parsewithclaims(")
                || preview.contains("signingmethodnone"));
    }

    private static boolean looksLikeAuthMiddlewareBypassGo(byte[] bytes) {
        String preview = decodeForHint(bytes);
        return containsAny(preview, GO_AUTH_FAILURE_RESPONSE_TOKENS)
                && containsAny(preview, GO_AUTH_FAILURE_STATUS_TOKENS)
                && containsAny(preview, GO_NEXT_HANDLER_TOKENS);
    }

    private static boolean looksLikePhpSecurityCandidate(byte[] bytes) {
        String preview = decodeForHint(bytes);
        if (!containsAny(preview, PHP_SECURITY_HINTS)) {
            return false;
        }
        return preview.contains("$_")
                || preview.contains("->input(")
                || preview.contains("request()->")
                || preview.contains("input(")
                || preview.contains("->param(")
                || preview.contains("php://input");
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
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static String decodeForHint(byte[] bytes) {
        int previewLength = Math.min(bytes != null ? bytes.length : 0, 65536);
        byte[] preview = bytes == null || bytes.length <= previewLength
                ? bytes
                : java.util.Arrays.copyOf(bytes, previewLength);
        DecodedText decoded = decodeText(preview);
        return decoded == null ? "" : decoded.text.toLowerCase(Locale.ROOT);
    }

    static boolean isTextTooLarge(byte[] bytes, long maxTextChars) {
        if (bytes == null) {
            return false;
        }
        long normalizedLimit = Math.max(1L, maxTextChars);
        int offset = 0;
        int bytesPerChar = 1;
        if (startsWith(bytes, new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF})) {
            offset = 3;
        } else if (startsWith(bytes, new byte[] {(byte) 0xFF, (byte) 0xFE})
                || startsWith(bytes, new byte[] {(byte) 0xFE, (byte) 0xFF})) {
            offset = 2;
            bytesPerChar = 2;
        }
        return ((long) Math.max(0, bytes.length - offset) / bytesPerChar) > normalizedLimit;
    }

    /*
     * 已移除 shouldDegradeForMemory()（内存优化阶段 2 / 方案 §3.2）。
     *
     * 原实现在三处「装载完再判断」后直接 stats.skip(MEMORY_PRESSURE, ...) 整包跳过扫描，
     * 是静默漏报的来源；其判据 totalMemory()-freeMemory() 还包含未回收垃圾，
     * 在 G1 下极易把「有大量可回收垃圾」误判成「内存不足」。
     *
     * 改为两遍流式后，峰值堆由有界队列容量决定、与制品体积解耦，不再需要预防性跳过。
     * OutOfMemoryError 的兜底处理（scanAndCollectDetailed 中的 catch）保留：
     * 那是真正发生 OOM 后的如实记录，而非预防性放弃扫描。
     *
     * detectorMemoryGuardEnabled / detectorMemoryPressureThreshold 两个配置项保留，
     * 以免既有部署的 .properties / 环境变量注入失败，但当前不再影响扫描覆盖面。
     */

    static DecodedText decodeText(byte[] bytes) {
        if (bytes == null) {
            return null;
        }
        if (bytes.length == 0) {
            return new DecodedText("", "UTF-8");
        }
        if (startsWith(bytes, new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF})) {
            return decodeStrict(bytes, 3, StandardCharsets.UTF_8, "UTF-8-BOM");
        }
        if (startsWith(bytes, new byte[] {(byte) 0xFF, (byte) 0xFE})) {
            return decodeStrict(bytes, 2, StandardCharsets.UTF_16LE, "UTF-16LE-BOM");
        }
        if (startsWith(bytes, new byte[] {(byte) 0xFE, (byte) 0xFF})) {
            return decodeStrict(bytes, 2, StandardCharsets.UTF_16BE, "UTF-16BE-BOM");
        }
        DecodedText utf8 = decodeStrict(bytes, 0, StandardCharsets.UTF_8, "UTF-8");
        if (utf8 != null) {
            return utf8;
        }
        return decodeStrict(bytes, 0, Charset.forName("GB18030"), "GB18030");
    }

    private static DecodedText decodeStrict(byte[] bytes, int offset, Charset charset, String charsetName) {
        if (offset >= bytes.length) {
            return new DecodedText("", charsetName);
        }
        CharsetDecoder decoder = charset.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            CharBuffer decoded = decoder.decode(ByteBuffer.wrap(bytes, offset, bytes.length - offset));
            return new DecodedText(decoded.toString(), charsetName);
        } catch (CharacterCodingException ignored) {
            return null;
        }
    }

    private static boolean startsWith(byte[] bytes, byte[] prefix) {
        if (bytes == null || prefix == null || bytes.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (bytes[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    private void normalizeVulnerability(VulnerabilityDTO dto, Long projectId, String fallbackFile) {
        if (dto == null) {
            return;
        }
        dto.setProjectId(projectId);
        String normalizedFallback = normalizeDetectorFilePath(fallbackFile);
        if (!StringUtils.hasText(dto.getFile())) {
            dto.setFile(normalizedFallback);
        } else {
            String normalizedFile = normalizeDetectorFilePath(dto.getFile());
            if (StringUtils.hasText(normalizedFallback)
                    && normalizedFallback.contains("!")
                    && !normalizedFile.contains("!")
                    && normalizedFallback.endsWith(normalizedFile)) {
                dto.setFile(normalizedFallback);
            } else {
                dto.setFile(normalizedFile);
            }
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

    private String normalizeDetectorFilePath(String path) {
        if (!StringUtils.hasText(path)) {
            return "";
        }
        String normalized = path.trim().replace('\\', '/');
        if (normalized.contains("!")) {
            while (normalized.startsWith("./")) {
                normalized = normalized.substring(2);
            }
            while (normalized.startsWith("/")) {
                normalized = normalized.substring(1);
            }
            return normalized;
        }
        return ArtifactPathNormalizer.normalize(normalized);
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

    private String buildClassCode(ScanExecutionContext ctx, String path, byte[] bytes) {
        String artifactKey = ctx != null && StringUtils.hasText(ctx.getArtifactFilename())
                ? ctx.getArtifactFilename()
                : ctx != null ? ctx.getFileUuid() : null;
        String decompiled = classDecompileCacheService.getOrDecompile(artifactKey, path, bytes);
        if (decompiled != null && !decompiled.startsWith("// 反编译失败")) {
            return decompiled;
        }
        return null;
    }

    private String detectLanguage(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".java") || lower.endsWith(".class")) {
            return "java";
        }
        if (lower.endsWith(".xml")) {
            return "xml";
        }
        if (lower.endsWith(".go")) {
            return "go";
        }
        if (lower.endsWith(".php")) {
            return "php";
        }
        if (lower.endsWith(".js") || lower.endsWith(".jsx")
                || lower.endsWith(".mjs") || lower.endsWith(".cjs")) {
            return "javascript";
        }
        if (lower.endsWith(".ts") || lower.endsWith(".tsx")) {
            return "typescript";
        }
        if (lower.endsWith(".py")) {
            return "python";
        }
        // 配置文件硬编码凭证检测（application.properties/application.yml 等）
        if (lower.endsWith(".properties") || lower.endsWith(".props")) {
            return "properties";
        }
        if (lower.endsWith(".yml") || lower.endsWith(".yaml")) {
            return "yaml";
        }
        return null;
    }

    private boolean isSupportedEntry(String path) {
        return detectLanguage(path) != null;
    }

    /** 组件忽略名单（启用条目）→ 匹配器；加载失败降级为空名单（不阻断扫描）。 */
    private ComponentIgnoreMatcher loadComponentIgnoreMatcher() {
        try {
            return ComponentIgnoreMatcher.fromRules(componentIgnoreRuleService.findEnabledEntries());
        } catch (Exception ex) {
            log.warn("[ArtifactSimpleDetector] 组件忽略名单加载失败，本次扫描按无名单继续: {}", ex.getMessage());
            return ComponentIgnoreMatcher.empty();
        }
    }

    /** 依赖代码扫描过滤器：ALL=忽略名单排除；CUSTOM=白名单（便捷路径无项目上下文时按 ALL）。 */
    private DependencyScanFilter loadDependencyScanFilter(ProjectConfig projectConfig) {
        if (projectConfig != null
                && DependencyScanModes.isCustom(projectConfig.getDependencyScanMode())) {
            return DependencyScanFilter.custom(
                    DependencyPatternMatcher.fromLines(projectConfig.getDependencyCustomPatterns()));
        }
        return DependencyScanFilter.all(loadComponentIgnoreMatcher());
    }

    private DependencyScanFilter loadDependencyScanFilterForCurrentRequest() {
        return DependencyScanFilter.all(loadComponentIgnoreMatcher());
    }

    private Map<String, byte[]> readDirectoryEntries(Path root,
                                                     List<String> blackList,
                                                     boolean includeDependencyCode,
                                                     long maxEntryBytes,
                                                     long maxTotalBytes,
                                                     ScanStats stats) throws IOException {
        final Map<String, byte[]> result = new LinkedHashMap<String, byte[]>();
        streamDirectoryEntries(root, blackList, loadDependencyScanFilterForCurrentRequest(), includeDependencyCode,
                maxEntryBytes, maxTotalBytes, stats,
                new EntrySink() {
                    @Override
                    public void accept(String path, byte[] bytes) {
                        result.put(path, bytes);
                    }
                });
        return result;
    }

    /**
     * 流式遍历目录条目：语义与 {@link #readDirectoryEntries} 一致，逐个文件交给 {@code sink}。
     */
    private void streamDirectoryEntries(Path root,
                                        List<String> blackList,
                                        DependencyScanFilter dependencyScanFilter,
                                        boolean includeDependencyCode,
                                        long maxEntryBytes,
                                        long maxTotalBytes,
                                        ScanStats stats,
                                        EntrySink result) throws IOException {
        long entryLimit = normalizeLimit(maxEntryBytes);
        ReadBudget budget = new ReadBudget(normalizeLimit(maxTotalBytes));
        try (Stream<Path> paths = Files.walk(root)) {
            Iterator<Path> iterator = paths.filter(Files::isRegularFile).iterator();
            while (iterator.hasNext()) {
                Path path = iterator.next();
                String relative = root.relativize(path).toString().replace('\\', '/');
                stats.totalEntries.incrementAndGet();
                if (budget.isExhausted()) {
                    stats.skip(SkipReason.TOTAL_LIMIT_EXCEEDED, relative);
                    continue;
                }
                if (DependencyScanFilter.isDependencyEntry(relative) && dependencyScanFilter.skip(relative)) {
                    stats.skip(SkipReason.COMPONENT_IGNORED, relative);
                    continue;
                }
                if (ArchiveBlacklistMatcher.matches(relative, blackList)) {
                    stats.skip(!includeDependencyCode && isDependencyEntry(relative)
                            ? SkipReason.DEPENDENCY_DISABLED : SkipReason.BLACKLISTED, relative);
                    continue;
                }
                if (!isSupportedEntry(relative)) {
                    stats.skip(SkipReason.UNSUPPORTED_EXTENSION, relative);
                    continue;
                }
                long size = Files.size(path);
                if (size > entryLimit) {
                    log.warn("[ArtifactSimpleDetector] 跳过超限条目 path={} size={} maxEntryBytes={}",
                            relative, size, entryLimit);
                    stats.skip(SkipReason.OVERSIZED_ENTRY, relative);
                    continue;
                }
                if (!budget.reserve(size)) {
                    stats.skip(SkipReason.TOTAL_LIMIT_EXCEEDED, relative);
                    continue;
                }
                result.accept(relative, Files.readAllBytes(path));
                stats.loadedEntries.incrementAndGet();
            }
        }
    }

    /**
     * 单条目回调（内存优化阶段 2）：让解压过程可以「即解即用」而不必先物化整张 Map。
     */
    private interface EntrySink {
        void accept(String path, byte[] bytes);
    }

    private Map<String, byte[]> readArchiveEntries(File archiveFile,
                                                   int maxUnpackDepth,
                                                   List<String> blacklistPrefixes,
                                                   boolean includeDependencyCode,
                                                   long maxEntryBytes,
                                                   long maxTotalBytes,
                                                   ScanStats stats) throws IOException {
        final Map<String, byte[]> result = new LinkedHashMap<String, byte[]>();
        streamArchiveEntries(archiveFile, maxUnpackDepth, blacklistPrefixes, loadDependencyScanFilterForCurrentRequest(),
                includeDependencyCode, maxEntryBytes, maxTotalBytes, stats,
                new EntrySink() {
                    @Override
                    public void accept(String path, byte[] bytes) {
                        result.put(path, bytes);
                    }
                });
        return result;
    }

    /**
     * 流式遍历归档条目：语义与 {@link #readArchiveEntries} 完全一致
     *（黑名单、依赖策略、单条目/总量预算、嵌套解包、stats 统计均不变），
     * 区别仅在于每个条目解出后立即交给 {@code sink}，调用方处理完即可释放，堆中不驻留全量字节。
     */
    private void streamArchiveEntries(File archiveFile,
                                      int maxUnpackDepth,
                                      List<String> blacklistPrefixes,
                                      DependencyScanFilter dependencyScanFilter,
                                      boolean includeDependencyCode,
                                      long maxEntryBytes,
                                      long maxTotalBytes,
                                      ScanStats stats,
                                      EntrySink sink) throws IOException {
        int depth = Math.max(1, maxUnpackDepth);
        ReadBudget budget = new ReadBudget(normalizeLimit(maxTotalBytes));
        InputStream in = new FileInputStream(archiveFile);
        try {
            collectEntries(
                    in, "", 1, depth, blacklistPrefixes, dependencyScanFilter, includeDependencyCode, sink,
                    normalizeLimit(maxEntryBytes), budget, stats);
        } finally {
            in.close();
        }
    }

    private void collectEntries(InputStream inputStream,
                                String pathPrefix,
                                int currentDepth,
                                int maxDepth,
                                List<String> blacklistPrefixes,
                                DependencyScanFilter dependencyScanFilter,
                                boolean includeDependencyCode,
                                EntrySink result,
                                long maxEntryBytes,
                                ReadBudget budget,
                                ScanStats stats) throws IOException {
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
                stats.totalEntries.incrementAndGet();
                if (budget.isExhausted()) {
                    stats.skip(SkipReason.TOTAL_LIMIT_EXCEEDED, fullPath);
                    zis.closeEntry();
                    continue;
                }
                // 依赖代码扫描过滤：ALL=忽略名单（jar 条目解包前拦截）；CUSTOM=白名单不匹配
                if (DependencyScanFilter.isDependencyEntry(fullPath) && dependencyScanFilter.skip(fullPath)) {
                    stats.skip(SkipReason.COMPONENT_IGNORED, fullPath);
                    zis.closeEntry();
                    continue;
                }
                if (ArchiveBlacklistMatcher.matches(fullPath, blacklistPrefixes)) {
                    stats.skip(!includeDependencyCode && isDependencyEntry(fullPath)
                            ? SkipReason.DEPENDENCY_DISABLED : SkipReason.BLACKLISTED, fullPath);
                    zis.closeEntry();
                    continue;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if (isSupportedEntry(name)) {
                    byte[] bytes = readEntryBytes(zis, maxEntryBytes, budget, fullPath, stats);
                    if (bytes != null) {
                        result.accept(fullPath, bytes);
                        stats.loadedEntries.incrementAndGet();
                    }
                } else if (lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".zip")) {
                    if (!includeDependencyCode) {
                        stats.skip(SkipReason.DEPENDENCY_DISABLED, fullPath);
                    } else if (currentDepth >= maxDepth) {
                        stats.skip(SkipReason.MAX_ARCHIVE_DEPTH, fullPath);
                    } else {
                        byte[] nestedBytes = readEntryBytes(zis, maxEntryBytes, budget, fullPath, stats);
                        if (nestedBytes != null && nestedBytes.length > 0) {
                            collectEntries(new ByteArrayInputStream(nestedBytes),
                                    fullPath + "!",
                                    currentDepth + 1,
                                    maxDepth,
                                    blacklistPrefixes,
                                    dependencyScanFilter,
                                    true,
                                    result,
                                    maxEntryBytes,
                                    budget,
                                    stats);
                        }
                    }
                } else {
                    stats.skip(SkipReason.UNSUPPORTED_EXTENSION, fullPath);
                }
                zis.closeEntry();
            }
        } finally {
            zis.close();
        }
    }

    private byte[] readEntryBytes(InputStream in,
                                  long maxEntryBytes,
                                  ReadBudget budget,
                                  String entryName,
                                  ScanStats stats) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        long total = 0L;
        int read;
        boolean oversized = false;
        while ((read = in.read(chunk)) != -1) {
            if (oversized) {
                continue;
            }
            total += read;
            if (total > maxEntryBytes) {
                log.warn("[ArtifactSimpleDetector] 跳过超限条目 entry={} maxEntryBytes={}", entryName, maxEntryBytes);
                stats.skip(SkipReason.OVERSIZED_ENTRY, entryName);
                oversized = true;
                continue;
            }
            if (!budget.reserve(read)) {
                stats.skip(SkipReason.TOTAL_LIMIT_EXCEEDED, entryName);
                oversized = true;
                continue;
            }
            buffer.write(chunk, 0, read);
        }
        return oversized ? null : buffer.toByteArray();
    }

    private long normalizeLimit(long value) {
        return Math.max(1L, value);
    }

    private static final class ReadBudget {
        private final long maxBytes;
        private long consumedBytes;
        private boolean exhausted;

        private ReadBudget(long maxBytes) {
            this.maxBytes = maxBytes;
        }

        private boolean reserve(long bytes) {
            if (exhausted) {
                return false;
            }
            consumedBytes += bytes;
            if (consumedBytes > maxBytes) {
                exhausted = true;
                return false;
            }
            return true;
        }

        private boolean isExhausted() {
            return exhausted;
        }
    }

    private List<String> loadBlackList(ProjectConfig projectConfig,
                                       ScanOptions scanOptions,
                                       boolean includeDependencyCode) {
        List<String> raw = envVariableService.getValueAsList("Unzip_file_blackList");
        List<String> blackList = new ArrayList<String>();
        for (String item : raw) {
            addConfiguredBlacklist(blackList, item);
        }

        if (scanOptions != null && scanOptions.getUnzipFileBlacklist() != null) {
            addConfiguredBlacklist(blackList, scanOptions.getUnzipFileBlacklist());
        } else if (projectConfig != null) {
            addConfiguredBlacklist(blackList, projectConfig.getUnzipFileBlacklist());
        }
        if (!includeDependencyCode) {
            for (String prefix : DEPENDENCY_BLACKLIST_PREFIXES) {
                addBlacklistPrefix(blackList, prefix);
            }
        }
        return blackList;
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

    private boolean isDependencyEntry(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String normalized = ArchiveBlacklistMatcher.normalizePath(path).toLowerCase(Locale.ROOT);
        if (normalized.contains("!")) {
            return true;
        }
        for (String prefix : DEPENDENCY_BLACKLIST_PREFIXES) {
            String normalizedPrefix = ArchiveBlacklistMatcher.normalizePrefix(prefix).toLowerCase(Locale.ROOT);
            if (normalized.startsWith(normalizedPrefix) || normalized.contains("/" + normalizedPrefix)) {
                return true;
            }
        }
        return false;
    }

    static final class DecodedText {
        private final String text;
        private final String charsetName;

        private DecodedText(String text, String charsetName) {
            this.text = text;
            this.charsetName = charsetName;
        }

        String getText() {
            return text;
        }

        String getCharsetName() {
            return charsetName;
        }
    }

    private enum SkipReason {
        BLACKLISTED("blacklisted"),
        DEPENDENCY_DISABLED("dependencyDisabled"),
        UNSUPPORTED_EXTENSION("unsupportedExtension"),
        OVERSIZED_ENTRY("oversizedEntry"),
        TOTAL_LIMIT_EXCEEDED("totalLimitExceeded"),
        TEXT_SIZE_LIMIT_EXCEEDED("textSizeLimitExceeded"),
        MEMORY_PRESSURE("memoryPressure"),
        MAX_ARCHIVE_DEPTH("maxArchiveDepth"),
        INVALID_PATH("invalidPath"),
        NO_DETECTOR_CAPABILITY("noDetectorCapability"),
        CLASS_SHADOWED_BY_SOURCE("classShadowedBySource"),
        OUTSIDE_INCREMENTAL_SCOPE("outsideIncrementalScope"),
        COMPONENT_IGNORED("componentIgnored"),
        DECODE_FAILED("decodeFailed"),
        DECOMPILE_FAILED("decompileFailed"),
        EMPTY_SOURCE("emptySource"),
        NO_DETECTOR_HINT("noSupportedDetectorHint");

        private final String metricKey;

        SkipReason(String metricKey) {
            this.metricKey = metricKey;
        }
    }

    private static final class ScanStats {
        private static final int SAMPLE_LIMIT = 20;

        private final AtomicInteger totalEntries = new AtomicInteger();
        private final AtomicInteger loadedEntries = new AtomicInteger();
        private final AtomicInteger candidateEntries = new AtomicInteger();
        private final AtomicInteger scannedEntries = new AtomicInteger();
        private final AtomicInteger sourceEntries = new AtomicInteger();
        private final AtomicInteger decompiledClassEntries = new AtomicInteger();
        private final AtomicInteger dependencyEntries = new AtomicInteger();
        private final Map<SkipReason, AtomicInteger> skipped = new ConcurrentHashMap<SkipReason, AtomicInteger>();
        private final Map<SkipReason, List<String>> samples = new ConcurrentHashMap<SkipReason, List<String>>();
        private final Map<String, AtomicInteger> decodedCharsets = new ConcurrentHashMap<String, AtomicInteger>();

        private void skip(SkipReason reason, String path) {
            skipped.computeIfAbsent(reason, key -> new AtomicInteger()).incrementAndGet();
            if (!StringUtils.hasText(path)) {
                return;
            }
            List<String> reasonSamples = samples.computeIfAbsent(
                    reason, key -> Collections.synchronizedList(new ArrayList<String>()));
            synchronized (reasonSamples) {
                if (reasonSamples.size() < SAMPLE_LIMIT) {
                    reasonSamples.add(path);
                }
            }
        }

        private void recordCharset(String charsetName) {
            if (StringUtils.hasText(charsetName)) {
                decodedCharsets.computeIfAbsent(charsetName, key -> new AtomicInteger()).incrementAndGet();
            }
        }

        private ArtifactDetectorScanResult toResult(int findingCount) {
            Map<String, Integer> skippedMetrics = new LinkedHashMap<String, Integer>();
            for (SkipReason reason : SkipReason.values()) {
                AtomicInteger count = skipped.get(reason);
                if (count != null && count.get() > 0) {
                    skippedMetrics.put(reason.metricKey, count.get());
                }
            }
            Map<String, Integer> charsetMetrics = new LinkedHashMap<String, Integer>();
            for (Map.Entry<String, AtomicInteger> entry : new TreeMap<String, AtomicInteger>(decodedCharsets).entrySet()) {
                charsetMetrics.put(entry.getKey(), entry.getValue().get());
            }
            List<AnalysisWarning> warnings = new ArrayList<AnalysisWarning>();
            addCoverageWarning(
                    warnings,
                    SkipReason.DECODE_FAILED,
                    "ARTIFACT_SOURCE_DECODE_FAILED",
                    "附加检测器有源码无法按 UTF-8/BOM/GB18030 严格解码，相关文件未扫描");
            addCoverageWarning(
                    warnings,
                    SkipReason.TOTAL_LIMIT_EXCEEDED,
                    "ARTIFACT_TOTAL_LIMIT_EXCEEDED",
                    "附加检测器制品总字节数超过限制，后续条目未扫描");
            addCoverageWarning(
                    warnings,
                    SkipReason.OVERSIZED_ENTRY,
                    "ARTIFACT_ENTRY_SIZE_LIMIT_EXCEEDED",
                    "附加检测器发现超过单条目大小限制的文件，相关文件未扫描");
            addCoverageWarning(
                    warnings,
                    SkipReason.TEXT_SIZE_LIMIT_EXCEEDED,
                    "ARTIFACT_TEXT_SIZE_LIMIT_EXCEEDED",
                    "附加检测器发现超过文本字符数限制的文件，相关文件未扫描");
            addCoverageWarning(
                    warnings,
                    SkipReason.MEMORY_PRESSURE,
                    "ARTIFACT_DETECTOR_MEMORY_PRESSURE",
                    "JVM 内存水位过高，附加检测器已降级或停止扫描");
            addCoverageWarning(
                    warnings,
                    SkipReason.DECOMPILE_FAILED,
                    "ARTIFACT_CLASS_DECOMPILE_FAILED",
                    "附加检测器有 class-only 条目反编译失败，相关类未扫描");
            return new ArtifactDetectorScanResult(
                    findingCount,
                    totalEntries.get(),
                    loadedEntries.get(),
                    candidateEntries.get(),
                    scannedEntries.get(),
                    sourceEntries.get(),
                    decompiledClassEntries.get(),
                    dependencyEntries.get(),
                    skippedMetrics,
                    charsetMetrics,
                    warnings);
        }

        private void addCoverageWarning(List<AnalysisWarning> warnings,
                                        SkipReason reason,
                                        String code,
                                        String message) {
            AtomicInteger value = skipped.get(reason);
            if (value == null || value.get() <= 0) {
                return;
            }
            List<String> reasonSamples = samples.get(reason);
            List<String> copiedSamples = reasonSamples == null
                    ? Collections.<String>emptyList()
                    : new ArrayList<String>(reasonSamples);
            Map<String, Object> details = new LinkedHashMap<String, Object>();
            details.put("skipReason", reason.metricKey);
            details.put("samplePaths", copiedSamples);
            warnings.add(AnalysisWarning.builder()
                    .code(code)
                    .message(message + "（" + value.get() + " 个）")
                    .stage(ScanStage.SAST_SCAN.name())
                    .severity("WARNING")
                    .count(value.get())
                    .path(copiedSamples.isEmpty() ? null : copiedSamples.get(0))
                    .details(details)
                    .build());
        }
    }

    private static final class ScanCandidate {
        private final String entryPath;
        private final byte[] bytes;
        private final String code;
        private final String language;
        private final boolean classEntry;
        private final boolean dependencyEntry;

        private ScanCandidate(String entryPath,
                              byte[] bytes,
                              String code,
                              String language,
                              boolean classEntry,
                              boolean dependencyEntry) {
            this.entryPath = entryPath;
            this.bytes = bytes;
            this.code = code;
            this.language = language;
            this.classEntry = classEntry;
            this.dependencyEntry = dependencyEntry;
        }
    }
}
