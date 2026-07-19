package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalCallGraphPruner;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalCallGraphUpdateGuard;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalArtifactSubsetBuilder;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFileSaveException;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.code_audit_backend.utils.ProgressManager;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveBlacklistMatcher;
import com.codeaudit.code_audit_backend.utils.archive.NestedArchiveEntryReader;
import com.codeaudit.code_audit_backend.utils.callgraph.AstInstructionCallGraphAlgorithm;
import com.codeaudit.code_audit_backend.utils.callgraph.JavaParserCallGraphAlgorithm;
import com.codeaudit.code_audit_backend.utils.callgraph.JavaSourceCallGraphAlgorithm;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 调用图解析：制品加载、策略选择、并发解析与 Neo4j 落库。
 */
@Service
public class CallGraphParseService {

    private static final Logger log = LoggerFactory.getLogger(CallGraphParseService.class);

    /** 项目 language 字段值：Java 源码（启用 Phase 1 + Phase 2 JavaParser 策略） */
    private static final String LANG_JAVA_SOURCE = "java源码";
    private static final String JAVA_SOURCE_GRAPH_VAR = "JavaSource_graph";
    private static final String JAVA_SOURCE_GRAPH_AST = "AST";
    private static final String JAVA_SOURCE_GRAPH_PARSER = "JavaParser";
    private static final String PRINT_GRAPH_LOG_VAR = "Print_Graph_Log";
    private static final String PRINT_GRAPH_LOG_YES = "YES";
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

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    @Value("${scan.callgraph.parallelism:5}")
    private int callGraphParallelism;

    private final MethodCallGraphService methodCallGraphService;
    private final EnvVariableService envVariableService;
    private final ProjectConfigRepository projectConfigRepository;
    private final UploadArtifactIntegrityService uploadArtifactIntegrityService;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;
    private final MethodRepository methodRepository;

    @Autowired
    public CallGraphParseService(MethodCallGraphService methodCallGraphService,
            EnvVariableService envVariableService,
            ProjectConfigRepository projectConfigRepository,
            UploadArtifactIntegrityService uploadArtifactIntegrityService,
            CallGraphRuntimeConfig callGraphRuntimeConfig,
            MethodRepository methodRepository) {
        this.methodCallGraphService = methodCallGraphService;
        this.envVariableService = envVariableService;
        this.projectConfigRepository = projectConfigRepository;
        this.uploadArtifactIntegrityService = uploadArtifactIntegrityService;
        this.callGraphRuntimeConfig = callGraphRuntimeConfig;
        this.methodRepository = methodRepository;
    }

    private final JavaSourceCallGraphAlgorithm javaParserAlgorithm = new JavaParserCallGraphAlgorithm();
    private final JavaSourceCallGraphAlgorithm astInstructionAlgorithm = new AstInstructionCallGraphAlgorithm();

    /**
     * 增量更新调用图：仅重解析变更/新增文件，并清理已删除类的方法节点。
     */
    public CallGraphParseStats parseCallGraphIncremental(Long projectId,
                                          String filename,
                                          IncrementalScanPlan plan,
                                          CallGraphProgressListener listener) throws Exception {
        if (projectId == null || plan == null || !plan.isIncremental()) {
            return parseCallGraph(projectId, filename, listener);
        }
        Path artifactPath = resolveUploadedArtifactPath(filename);
        if (artifactPath == null) {
            throw new IllegalStateException("上传制品不存在: " + filename);
        }
        assertArtifactIntegrity(artifactPath, filename, projectId);

        List<String> blackList = loadBlackList(projectId);
        Map<String, byte[]> fileBytesMap;
        if (Files.isDirectory(artifactPath)) {
            fileBytesMap = readDirectoryEntries(artifactPath, blackList);
        } else {
            fileBytesMap = readZipEntries(artifactPath.toFile(), blackList, callGraphRuntimeConfig.resolvedUnpackMaxDepth());
        }

        Map<String, byte[]> subset = IncrementalArtifactSubsetBuilder.buildParseSubset(
                fileBytesMap, plan.safeChangedFiles());
        IncrementalCallGraphUpdateGuard.SubsetDecision decision =
                IncrementalCallGraphUpdateGuard.decide(plan.safeChangedFiles(), subset);

        if (decision == IncrementalCallGraphUpdateGuard.SubsetDecision.REJECT) {
            throw new IllegalStateException(
                    "增量调用图：变更文件未匹配到制品条目 projectId=" + projectId
                            + " changedFiles=" + plan.safeChangedFiles().size()
                            + " artifactEntries=" + fileBytesMap.size()
                            + "（已保留现有调用图，未删库）");
        }

        if (decision == IncrementalCallGraphUpdateGuard.SubsetDecision.DELETE_ONLY) {
            deleteIncrementalClasses(projectId, plan.getDeletedFiles(), Collections.<String>emptySet());
            CallGraphParseStats deleteOnlyStats = new CallGraphParseStats(
                    "增量-仅删除", "", 0, 0, 0, 0, 0, 0,
                    Collections.<String>emptyList(), Collections.<String>emptyList());
            log.info("增量调用图：仅删除类 projectId={} deletedFiles={}",
                    projectId, plan.getDeletedFiles() != null ? plan.getDeletedFiles().size() : 0);
            return deleteOnlyStats;
        }

        java.util.Set<String> classesToReplace = collectIncrementalReplaceClasses(plan);

        logArtifactInventory(projectId, subset);

        String language = resolveProjectLanguage(projectId);
        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(subset, language);
        logSplitDecision(projectId, split, language);

        ParseSplitResult parsed = parseArtifactSplitWithoutPersist(split, projectId, listener);
        assertIncrementalParseSucceeded(projectId, parsed.stats);

        persistIncrementalCallGraph(projectId, listener, parsed.accumulator,
                classesToReplace, plan.getDeletedFiles());

        CallGraphParseStats stats = new CallGraphParseStats(
                parsed.stats.getStrategy(),
                parsed.stats.getAlgorithm(),
                parsed.stats.getTotalFiles(),
                parsed.stats.getSuccessFiles(),
                parsed.stats.getEmptyFiles(),
                parsed.stats.getFailedFiles(),
                parsed.accumulator.getNodeCount(),
                parsed.accumulator.getRelationshipCount(),
                parsed.stats.getFailedEntries(),
                parsed.stats.getEmptyEntries());
        log.info("增量调用图更新完成 projectId={} changedEntries={} replaceClasses={} stats={}",
                projectId, subset.size(), classesToReplace.size(), stats.toLogLine());
        emitQualityWarningIfNeeded(projectId, stats);
        return stats;
    }

    private void assertIncrementalParseSucceeded(Long projectId, CallGraphParseStats stats) {
        if (stats == null || stats.getTotalFiles() <= 0) {
            return;
        }
        if (stats.getSuccessFiles() > 0) {
            return;
        }
        throw new IllegalStateException(
                "增量调用图解析无成功文件 projectId=" + projectId
                        + " total=" + stats.getTotalFiles()
                        + " failed=" + stats.getFailedFiles()
                        + " empty=" + stats.getEmptyFiles()
                        + "（已保留现有调用图，未删旧节点）");
    }

    private static final class ParseSplitResult {
        private final CallGraphParseStats stats;
        private final CallGraphProjectAccumulator accumulator;

        ParseSplitResult(CallGraphParseStats stats, CallGraphProjectAccumulator accumulator) {
            this.stats = stats;
            this.accumulator = accumulator;
        }
    }

    private ParseSplitResult parseArtifactSplitWithoutPersist(CallGraphArtifactSplit split,
                                                              Long projectId,
                                                              CallGraphProgressListener listener) throws Exception {
        switch (split.getMode()) {
            case SOURCE_ONLY:
                log.info("[java源码] 规范化后 .java 文件数: {}", split.getJavaFiles().size());
                return parseJavaSourceWithoutPersist(split.getJavaFiles(), projectId, listener);
            case BYTECODE_ONLY:
                return parseBytecodeWithoutPersist(split.getClassFiles(), projectId, listener);
            case MIXED:
                return parseMixedWithoutPersist(split, projectId, listener);
            default:
                throw new IllegalStateException("未知调用图分流模式: " + split.getMode());
        }
    }

    private ParseSplitResult parseJavaSourceWithoutPersist(Map<String, byte[]> fileBytesMap,
                                                           Long projectId,
                                                           CallGraphProgressListener listener) throws Exception {
        List<String> javaEntries = new ArrayList<String>(fileBytesMap.keySet());
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(fileBytesMap);
        final JavaSourceCallGraphAlgorithm algorithm = resolveJavaSourceCallGraphAlgorithm();
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        ParseProgressScope progressScope = new ParseProgressScope(projectId, listener, javaEntries.size());
        CallGraphParseStats stats = runParsePhase(
                javaEntries,
                fileBytesMap,
                projectId,
                parseProcessorForSource(algorithm, sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "增量-java源码",
                algorithm.name(),
                accumulator,
                progressScope);
        return new ParseSplitResult(stats, accumulator);
    }

    private ParseSplitResult parseBytecodeWithoutPersist(Map<String, byte[]> fileBytesMap,
                                                         Long projectId,
                                                         CallGraphProgressListener listener) throws Exception {
        List<String> classEntries = new ArrayList<String>(fileBytesMap.keySet());
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        ParseProgressScope progressScope = new ParseProgressScope(projectId, listener, classEntries.size());
        CallGraphParseStats stats = runParsePhase(
                classEntries,
                fileBytesMap,
                projectId,
                parseProcessorForBytecode(projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "增量-字节码",
                "ASM",
                accumulator,
                progressScope);
        return new ParseSplitResult(stats, accumulator);
    }

    private ParseSplitResult parseMixedWithoutPersist(CallGraphArtifactSplit split,
                                                      Long projectId,
                                                      CallGraphProgressListener listener) throws Exception {
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        final JavaSourceCallGraphAlgorithm algorithm = resolveJavaSourceCallGraphAlgorithm();
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(split.getJavaFiles());

        List<String> javaEntries = new ArrayList<String>(split.getJavaFiles().keySet());
        List<String> classEntries = new ArrayList<String>(split.getClassFiles().keySet());
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        ParseProgressScope progressScope = new ParseProgressScope(
                projectId, listener, javaEntries.size() + classEntries.size());

        CallGraphParseStats javaStats = runParsePhase(
                javaEntries,
                split.getJavaFiles(),
                projectId,
                parseProcessorForSource(algorithm, sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "增量-混编-源码",
                algorithm.name(),
                accumulator,
                progressScope);

        CallGraphParseStats classStats = runParsePhase(
                classEntries,
                split.getClassFiles(),
                projectId,
                parseProcessorForBytecode(projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "增量-混编-字节码",
                "ASM",
                accumulator,
                progressScope);

        String algoLabel = algorithm.name() + "+ASM";
        CallGraphParseStats merged = CallGraphParseStats.merge(
                javaStats, classStats, "增量-混编（java+class）", algoLabel,
                accumulator.getNodeCount(), accumulator.getRelationshipCount());
        return new ParseSplitResult(merged, accumulator);
    }

    private java.util.Set<String> collectIncrementalReplaceClasses(IncrementalScanPlan plan) {
        java.util.Set<String> classes = new java.util.HashSet<String>(plan.safeImpactClassNames());
        for (String changed : plan.safeChangedFiles()) {
            String className = ArtifactPathNormalizer.toClassName(changed);
            if (org.springframework.util.StringUtils.hasText(className)) {
                classes.add(className);
            }
        }
        return classes;
    }

    private void persistIncrementalCallGraph(Long projectId,
                                             CallGraphProgressListener listener,
                                             CallGraphProjectAccumulator accumulator,
                                             java.util.Set<String> classesToReplace,
                                             List<String> deletedFilePaths) throws Exception {
        persistAccumulator(projectId, listener, accumulator);
        try {
            pruneStaleMethodsAfterIncrementalMerge(projectId, classesToReplace, accumulator);
            deleteIncrementalClasses(projectId, deletedFilePaths, Collections.<String>emptySet());
        } catch (Exception cleanupEx) {
            log.error("[CallGraph] 增量写库成功但清理陈旧节点失败 projectId={}: {}",
                    projectId, cleanupEx.getMessage(), cleanupEx);
            throw cleanupEx;
        }
    }

    private void pruneStaleMethodsAfterIncrementalMerge(Long projectId,
                                                        java.util.Set<String> classNames,
                                                        CallGraphProjectAccumulator accumulator) {
        int pruned = IncrementalCallGraphPruner.pruneStaleMethods(
                projectId, classNames, accumulator, methodRepository);
        if (pruned > 0) {
            log.info("[CallGraph] 增量清理陈旧方法节点 projectId={} pruned={}", projectId, pruned);
        }
    }

    private void deleteIncrementalClasses(Long projectId,
                                          List<String> deletedFilePaths,
                                          java.util.Set<String> replaceClassNames) {
        java.util.Set<String> toDelete = new java.util.HashSet<String>();
        if (replaceClassNames != null) {
            toDelete.addAll(replaceClassNames);
        }
        if (deletedFilePaths != null) {
            for (String deleted : deletedFilePaths) {
                String className = ArtifactPathNormalizer.toClassName(deleted);
                if (org.springframework.util.StringUtils.hasText(className)) {
                    toDelete.add(className);
                }
            }
        }
        for (String className : toDelete) {
            methodRepository.deleteMethodsByClassName(projectId, className);
        }
        if (!toDelete.isEmpty()) {
            log.info("[CallGraph] 增量删旧方法节点 projectId={} classes={}", projectId, toDelete.size());
        }
    }

    /**
     *
     * @param projectId 项目 ID（可为 null）
     * @param filename  上传文件名或相对路径
     * @param listener  解析阶段进度（0–100）；为 null 时写 legacy {@link ProgressManager}（仅废弃接口使用）
     * @return 解析阶段汇总统计
     */
    public CallGraphParseStats parseCallGraph(Long projectId, String filename, CallGraphProgressListener listener)
            throws Exception {
        Path artifactPath = resolveUploadedArtifactPath(filename);
        if (artifactPath == null) {
            Path primary = Paths.get(uploadFilePath).resolve(filename == null ? "" : filename.replace("\\", "/"))
                    .normalize();
            throw new IllegalStateException(
                    "上传文件/目录不存在或已被删除，请重新操作后再解析。配置路径: " + primary.toAbsolutePath());
        }

        assertArtifactIntegrity(artifactPath, filename, projectId);

        if (projectId != null) {
            try {
                methodCallGraphService.deleteMethodCallGraphByProjectId(projectId);
                log.info("项目 [{}] 已清除旧调用图节点，开始重建", projectId);
            } catch (Exception clearEx) {
                log.warn("清除项目 [{}] 旧调用图节点失败，继续解析: {}", projectId, clearEx.getMessage());
            }
        }

        List<String> blackList = loadBlackList(projectId);

        Map<String, byte[]> fileBytesMap;
        if (Files.isDirectory(artifactPath)) {
            fileBytesMap = readDirectoryEntries(artifactPath, blackList);
            log.info("源码目录读取完成，共 {} 个文件", fileBytesMap.size());
        } else {
            int unpackDepth = callGraphRuntimeConfig.resolvedUnpackMaxDepth();
            fileBytesMap = readZipEntries(artifactPath.toFile(), blackList, unpackDepth);
            log.info("ZIP/JAR 读取完成，共 {} 个文件，嵌套解包层数={}", fileBytesMap.size(), unpackDepth);
        }

        String language = resolveProjectLanguage(projectId);
        log.info("项目 [{}] language={}", projectId, language);

        logArtifactInventory(projectId, fileBytesMap);

        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(fileBytesMap, language);
        logSplitDecision(projectId, split, language);
        CallGraphParseStats stats = dispatchArtifactSplit(split, projectId, listener);
        emitQualityWarningIfNeeded(projectId, stats);
        return stats;
    }

    /**
     * 解析上传目录中的 JAR/ZIP 或源码目录，支持：
     * <ul>
     *   <li>普通文件（ZIP / JAR / WAR 等压缩包）</li>
     *   <li>目录（Git 拉取后未压缩直接存放的源码目录）</li>
     * </ul>
     */
    public Path resolveUploadedArtifactPath(String filename) {
        if (filename == null || filename.trim().isEmpty()) {
            return null;
        }
        String baseName = filename.replace('\\', '/');
        if (baseName.contains("..")) {
            log.warn("拒绝非法 filename: {}", filename);
            return null;
        }
        Path configured = Paths.get(uploadFilePath).resolve(baseName).normalize();
        if (Files.exists(configured) && (Files.isRegularFile(configured) || Files.isDirectory(configured))) {
            return configured;
        }
        Path userDir = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        List<Path> candidates = new ArrayList<Path>();
        candidates.add(userDir.resolve("uploads").resolve(baseName).normalize());
        candidates.add(userDir.resolve("backend").resolve("uploads").resolve(baseName).normalize());
        if (userDir.getParent() != null) {
            candidates.add(userDir.getParent().resolve("backend").resolve("uploads").resolve(baseName).normalize());
        }
        for (Path c : candidates) {
            if (Files.exists(c) && (Files.isRegularFile(c) || Files.isDirectory(c))) {
                log.info("已解析上传制品（回退路径）: {}", c);
                return c;
            }
        }
        return null;
    }

    /** 解析前校验上传制品 SHA-256 / 大小，避免损坏文件进入关系图流水线。 */
    public void assertArtifactIntegrity(Path artifactPath, String filename, Long projectId) {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            throw new IllegalStateException("制品不存在: " + artifactPath);
        }
        java.util.Optional<FileInfo> fileInfoOpt =
                uploadArtifactIntegrityService.resolveFileInfo(filename, projectId);
        if (fileInfoOpt.isPresent()) {
            uploadArtifactIntegrityService.assertIntact(artifactPath, fileInfoOpt.get());
            return;
        }
        if (Files.isRegularFile(artifactPath)) {
            log.warn("未找到 file_info 元数据，跳过完整性校验: path={} projectId={}",
                    artifactPath, projectId);
        }
    }

    private String resolveProjectLanguage(Long projectId) {
        if (projectId == null) {
            return "";
        }
        ProjectConfig cfg = projectConfigRepository.findByProjectId(projectId);
        return cfg != null && cfg.getLanguage() != null ? cfg.getLanguage() : "";
    }

    private void logSplitDecision(Long projectId, CallGraphArtifactSplit split, String language) {
        log.info("项目 [{}] 解析策略: {} | .java={} .class={} overlappingClass={}",
                projectId,
                split.getMode(),
                split.getJavaFiles().size(),
                split.getClassFiles().size(),
                split.getOverlappingClassFiles());
        if (split.getOverlappingClassFiles() > 0) {
            log.info("[CallGraph] 混编源码主图启用字节码补边，overlappingClassFiles={} 将参与解析并由聚合器去重",
                    split.getOverlappingClassFiles());
        }
        if (LANG_JAVA_SOURCE.equals(language)
                && split.getMode() == CallGraphArtifactSplit.Mode.BYTECODE_ONLY
                && !split.getClassFiles().isEmpty()) {
            log.warn("[CallGraph] 项目 language=java源码 但制品仅含 .class，已走字节码解析 projectId={}",
                    projectId);
        }
    }

    private CallGraphParseStats dispatchArtifactSplit(CallGraphArtifactSplit split,
                                                      Long projectId,
                                                      CallGraphProgressListener listener) throws Exception {
        switch (split.getMode()) {
            case SOURCE_ONLY:
                log.info("[java源码] 规范化后 .java 文件数: {}", split.getJavaFiles().size());
                return processJavaSourceStrategy(split.getJavaFiles(), projectId, listener);
            case BYTECODE_ONLY:
                return processBytecodeStrategy(split.getClassFiles(), projectId, listener);
            case MIXED:
                return processMixedStrategy(split, projectId, listener);
            default:
                throw new IllegalStateException("未知调用图分流模式: " + split.getMode());
        }
    }

    private CallGraphParseStats processMixedStrategy(CallGraphArtifactSplit split,
                                                   Long projectId,
                                                   CallGraphProgressListener listener) throws Exception {
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        final JavaSourceCallGraphAlgorithm algorithm = resolveJavaSourceCallGraphAlgorithm();
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(split.getJavaFiles());
        log.info("[混编] JavaSource_graph={}，源码算法={}，.java={} .class={}",
                readJavaSourceGraphSwitchRaw(), algorithm.name(),
                split.getJavaFiles().size(), split.getClassFiles().size());

        List<String> javaEntries = new ArrayList<String>(split.getJavaFiles().keySet());
        List<String> classEntries = new ArrayList<String>(split.getClassFiles().keySet());
        int totalFiles = javaEntries.size() + classEntries.size();

        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        ParseProgressScope progressScope = new ParseProgressScope(projectId, listener, totalFiles);

        CallGraphParseStats javaStats = runParsePhase(
                javaEntries,
                split.getJavaFiles(),
                projectId,
                parseProcessorForSource(algorithm, sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "混编-源码",
                algorithm.name(),
                accumulator,
                progressScope);

        CallGraphParseStats classStats = runParsePhase(
                classEntries,
                split.getClassFiles(),
                projectId,
                parseProcessorForBytecode(projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "混编-字节码",
                "ASM",
                accumulator,
                progressScope);

        persistAccumulator(projectId, listener, accumulator);

        String algoLabel = algorithm.name() + "+ASM";
        return CallGraphParseStats.merge(javaStats, classStats,
                "混编（java+class）", algoLabel,
                accumulator.getNodeCount(), accumulator.getRelationshipCount());
    }

    private FileParseProcessor parseProcessorForSource(final JavaSourceCallGraphAlgorithm algorithm,
                                                       final Map<String, String> sharedGlobalIndex,
                                                       final Long projectId,
                                                       final boolean printGraphLogEnabled) {
        return new FileParseProcessor() {
            @Override
            public CallGraphFilePayload parse(String entryName, byte[] fileBytes, String className) {
                MethodCallGraphGenerator generator = algorithm.createGenerator(sharedGlobalIndex);
                return methodCallGraphService.parseCallGraphFile(
                        entryName, generator, fileBytes, className, projectId, printGraphLogEnabled);
            }
        };
    }

    private FileParseProcessor parseProcessorForBytecode(final Long projectId,
                                                         final boolean printGraphLogEnabled) {
        return new FileParseProcessor() {
            @Override
            public CallGraphFilePayload parse(String entryName, byte[] fileBytes, String className) {
                MethodCallGraphGenerator generator = new MethodCallGraphGenerator();
                return methodCallGraphService.parseCallGraphFile(
                        entryName, generator, fileBytes, className, projectId, printGraphLogEnabled);
            }
        };
    }

    private CallGraphParseStats processJavaSourceStrategy(Map<String, byte[]> fileBytesMap, Long projectId,
            CallGraphProgressListener listener) throws Exception {
        List<String> javaEntries = new ArrayList<String>();
        for (String name : fileBytesMap.keySet()) {
            if (name.endsWith(".java")) {
                javaEntries.add(name);
            }
        }
        log.info("[Java源码] 共 {} 个 .java 文件", javaEntries.size());

        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(fileBytesMap);
        final JavaSourceCallGraphAlgorithm algorithm = resolveJavaSourceCallGraphAlgorithm();
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        log.info("[Java源码] JavaSource_graph={}，采用 {} 算法", readJavaSourceGraphSwitchRaw(), algorithm.name());

        return runParseThenPersistPipeline(javaEntries, fileBytesMap, projectId, listener,
                parseProcessorForSource(algorithm, sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled, "java源码", algorithm.name());
    }

    private JavaSourceCallGraphAlgorithm resolveJavaSourceCallGraphAlgorithm() {
        String raw = readJavaSourceGraphSwitchRaw();
        String effective = resolveJavaSourceGraphSwitch(raw);
        logJavaSourceGraphSwitch(raw, effective);
        if (JAVA_SOURCE_GRAPH_AST.equalsIgnoreCase(effective)) {
            return astInstructionAlgorithm;
        }
        return javaParserAlgorithm;
    }

    static String resolveJavaSourceGraphSwitch(String raw) {
        return CallGraphSettingsDefaults.normalizeJavaSourceGraphAlgorithm(raw);
    }

    static boolean isInvalidJavaSourceGraphSwitch(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String normalized = raw.trim();
        return !JAVA_SOURCE_GRAPH_AST.equalsIgnoreCase(normalized)
                && !JAVA_SOURCE_GRAPH_PARSER.equalsIgnoreCase(normalized);
    }

    private void logJavaSourceGraphSwitch(String raw, String effective) {
        if (isInvalidJavaSourceGraphSwitch(raw)) {
            log.warn("[CallGraph] JavaSource_graph 非法值={}，已回退到 {}", raw, effective);
        }
        if (JAVA_SOURCE_GRAPH_PARSER.equalsIgnoreCase(effective)) {
            log.warn("[CallGraph] JavaSource_graph=JavaParser 使用旧源码调用图算法，可能导致重载、链式调用等场景断链，建议使用 AST");
        }
        log.info("[CallGraph] JavaSource_graph 原始值={}，实际生效={}", raw, effective);
    }

    private String readJavaSourceGraphSwitchRaw() {
        return envVariableService.findByVarName(JAVA_SOURCE_GRAPH_VAR)
                .filter(ev -> ev.isEnabled() && ev.getVarValue() != null)
                .map(ev -> ev.getVarValue().trim())
                .filter(v -> !v.isEmpty())
                .orElse(CallGraphSettingsDefaults.DEFAULT_JAVA_SOURCE_GRAPH);
    }

    private boolean isPrintGraphLogEnabled() {
        return envVariableService.findByVarName(PRINT_GRAPH_LOG_VAR)
                .filter(ev -> ev.isEnabled() && ev.getVarValue() != null)
                .map(ev -> ev.getVarValue().trim())
                .map(v -> PRINT_GRAPH_LOG_YES.equalsIgnoreCase(v))
                .orElse(false);
    }

    private CallGraphParseStats processBytecodeStrategy(Map<String, byte[]> fileBytesMap, Long projectId,
            CallGraphProgressListener listener) throws Exception {
        List<String> classEntries = new ArrayList<String>();
        for (String name : fileBytesMap.keySet()) {
            if (name.endsWith(".class")) {
                classEntries.add(name);
            }
        }
        log.info("[Java字节码] 共 {} 个 .class 文件", classEntries.size());
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();

        return runParseThenPersistPipeline(classEntries, fileBytesMap, projectId, listener,
                parseProcessorForBytecode(projectId, printGraphLogEnabled),
                printGraphLogEnabled, "字节码（ASM）", "ASM");
    }

    private List<String> loadBlackList(Long projectId) {
        List<String> raw = envVariableService.getValueAsList("Unzip_file_blackList");
        List<String> blackList = new ArrayList<String>();
        for (String item : raw) {
            addBlacklistPrefix(blackList, item);
        }

        ProjectConfig projectConfig = projectId != null ? projectConfigRepository.findByProjectId(projectId) : null;
        if (projectConfig != null) {
            addConfiguredBlacklist(blackList, projectConfig.getUnzipFileBlacklist());
            if (!Boolean.TRUE.equals(projectConfig.getScanDependencies())) {
                for (String prefix : DEPENDENCY_BLACKLIST_PREFIXES) {
                    addBlacklistPrefix(blackList, prefix);
                }
                log.info("[黑名单] 项目 [{}] 未开启扫描依赖，已排除常见依赖目录", projectId);
            }
        }
        if (!blackList.isEmpty()) {
            log.info("[黑名单] 已加载 {} 个目录: {}", blackList.size(), blackList);
        }
        return blackList;
    }

    private void addConfiguredBlacklist(List<String> blackList, String value) {
        if (value == null || value.trim().isEmpty()) {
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

    private Map<String, byte[]> readDirectoryEntries(Path rootDir, List<String> blackList) throws Exception {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        Files.walk(rootDir)
                .filter(Files::isRegularFile)
                .forEach(file -> {
                    String relativePath = rootDir.relativize(file).toString().replace('\\', '/');
                    if (!relativePath.endsWith(".class") && !relativePath.endsWith(".java")) {
                        return;
                    }
                    if (ArchiveBlacklistMatcher.matches(relativePath, blackList)) {
                        log.debug("[黑名单] 跳过: {}", relativePath);
                        return;
                    }
                    try {
                        result.put(relativePath, Files.readAllBytes(file));
                    } catch (IOException e) {
                        log.warn("[目录读取] 跳过无法读取的文件: {}, 原因: {}", relativePath, e.getMessage());
                    }
                });
        return result;
    }

    private Map<String, byte[]> readZipEntries(File zipFile, List<String> blackList, int maxUnpackDepth)
            throws Exception {
        return NestedArchiveEntryReader.readClassAndJavaEntries(zipFile, maxUnpackDepth, blackList);
    }

    private Map<String, byte[]> normalizeJavaSourceKeys(Map<String, byte[]> raw) {
        return CallGraphArtifactSplit.normalizeJavaSourceKeys(raw);
    }

    private static String toClassName(String entryName) {
        return CallGraphClassNameResolver.entryToClassName(entryName);
    }

    /** @deprecated 改用 {@link #readZipEntries}，保留此方法以防外部调用 */
    @Deprecated
    private Map<String, byte[]> readJarEntries(File jarFile, List<String> blackList) throws Exception {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        try (java.util.jar.JarFile jar = new java.util.jar.JarFile(jarFile)) {
            java.util.Enumeration<java.util.jar.JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                java.util.jar.JarEntry entry = entries.nextElement();
                String name = entry.getName();
                if (entry.isDirectory()) {
                    continue;
                }
                if (!name.endsWith(".class") && !name.endsWith(".java")) {
                    continue;
                }
                if (ArchiveBlacklistMatcher.matches(name, blackList)) {
                    log.debug("[黑名单] 跳过: {}", name);
                    continue;
                }
                try (InputStream is = jar.getInputStream(entry);
                        ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[4096];
                    int len;
                    while ((len = is.read(buf)) > 0) {
                        baos.write(buf, 0, len);
                    }
                    result.put(name, baos.toByteArray());
                }
            }
        }
        return result;
    }

    private interface FileParseProcessor {
        CallGraphFilePayload parse(String entryName, byte[] fileBytes, String className);
    }

    private static final class ParseProgressScope {
        private final Long projectId;
        private final CallGraphProgressListener listener;
        private final int total;
        private final AtomicInteger processed = new AtomicInteger();

        ParseProgressScope(Long projectId, CallGraphProgressListener listener, int total) {
            this.projectId = projectId;
            this.listener = listener;
            this.total = Math.max(0, total);
        }

        void tick(String message) {
            if (total <= 0) {
                return;
            }
            int cur = processed.incrementAndGet();
            if (listener != null) {
                double parsePct = (double) cur / total * 100.0;
                listener.onProgress(parsePct, message);
            } else if (projectId != null) {
                double webPct = (double) cur / total * 85.0;
                ProgressManager.updateProgressPercent(projectId, webPct, message);
            }
        }
    }

    private CallGraphParseStats runParseThenPersistPipeline(List<String> entries,
            Map<String, byte[]> fileBytesMap,
            Long projectId,
            CallGraphProgressListener listener,
            FileParseProcessor parseProcessor,
            boolean printGraphLogEnabled,
            String strategyLabel,
            String graphAlgoName) throws Exception {
        if (projectId != null && listener == null) {
            ProgressManager.initProgress(projectId, entries.size());
        }
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        ParseProgressScope progressScope = new ParseProgressScope(projectId, listener, entries.size());
        CallGraphParseStats stats = runParsePhase(
                entries,
                fileBytesMap,
                projectId,
                parseProcessor,
                printGraphLogEnabled,
                strategyLabel,
                graphAlgoName,
                accumulator,
                progressScope);
        persistAccumulator(projectId, listener, accumulator);
        return new CallGraphParseStats(
                stats.getStrategy(),
                stats.getAlgorithm(),
                stats.getTotalFiles(),
                stats.getSuccessFiles(),
                stats.getEmptyFiles(),
                stats.getFailedFiles(),
                accumulator.getNodeCount(),
                accumulator.getRelationshipCount(),
                stats.getFailedEntries(),
                stats.getEmptyEntries());
    }

    private CallGraphParseStats runParsePhase(List<String> entries,
                                              Map<String, byte[]> fileBytesMap,
                                              Long projectId,
                                              FileParseProcessor parseProcessor,
                                              boolean printGraphLogEnabled,
                                              String strategyLabel,
                                              String graphAlgoName,
                                              CallGraphProjectAccumulator accumulator,
                                              ParseProgressScope progressScope) throws Exception {
        int total = entries.size();
        AtomicInteger parseFailed = new AtomicInteger();
        AtomicInteger parseEmpty = new AtomicInteger();
        List<String> failedNames = Collections.synchronizedList(new ArrayList<String>());
        List<String> emptyNames = Collections.synchronizedList(new ArrayList<String>());

        if (total == 0) {
            return new CallGraphParseStats(strategyLabel, graphAlgoName, 0, 0, 0, 0,
                    accumulator.getNodeCount(), accumulator.getRelationshipCount(),
                    failedNames, emptyNames);
        }

        log.info("[Phase2a] 开始并发解析（{} / {}），共 {} 个文件，parallelism={}",
                strategyLabel, graphAlgoName, total, resolveParseParallelism());
        ExecutorService pool = Executors.newFixedThreadPool(resolveParseParallelism());
        for (String entryName : entries) {
            pool.submit(MdcUtils.wrap(new Runnable() {
                @Override
                public void run() {
                    try {
                        byte[] bytes = fileBytesMap.get(entryName);
                        if (bytes == null) {
                            parseFailed.incrementAndGet();
                            failedNames.add(entryName + "  [制品条目缺失: fileBytesMap 无此 key]");
                            log.warn("[Phase2a] 跳过 {}：fileBytesMap 中无对应字节", entryName);
                            if (progressScope != null) {
                                progressScope.tick("解析失败: " + entryName);
                            }
                            return;
                        }
                        String className = toClassName(entryName);
                        CallGraphFilePayload payload = parseProcessor.parse(entryName, bytes, className);
                        if (payload == null) {
                            parseEmpty.incrementAndGet();
                            emptyNames.add(entryName + "  [空图: " + className + "]");
                        } else {
                            accumulator.merge(payload);
                            if (printGraphLogEnabled) {
                                log.debug("[PRINT_GRAPH_LOG][{}] 解析完成 projectId={} entry={} class={} nodes={} edges={}",
                                        graphAlgoName, projectId, entryName, className,
                                        payload.getMethodNodes().size(), payload.getRelationships().size());
                            }
                        }
                        if (progressScope != null) {
                            progressScope.tick("解析: " + entryName);
                        }
                        log.debug("[Phase2a] 完成: {}", entryName);
                    } catch (CallGraphFileSaveException e) {
                        parseFailed.incrementAndGet();
                        if (progressScope != null) {
                            progressScope.tick("解析失败: " + entryName);
                        }
                        String root = e.getCause() != null
                                ? e.getCause().getClass().getSimpleName() + ": " + e.getCause().getMessage()
                                : e.getMessage();
                        failedNames.add(entryName + "  [解析失败: " + e.getMessage() + " | root=" + root + "]");
                        log.warn("[Phase2a 失败] {} | projectId={} className={} | {} | root={}",
                                entryName, e.getProjectId(), e.getClassName(), e.getMessage(), root, e);
                    } catch (Exception e) {
                        parseFailed.incrementAndGet();
                        if (progressScope != null) {
                            progressScope.tick("解析失败: " + entryName);
                        }
                        failedNames.add(entryName + "  [" + e.getClass().getSimpleName() + ": " + e.getMessage() + "]");
                        log.warn("[Phase2a 失败] {} | {}", entryName, e.getMessage(), e);
                    }
                }
            }));
        }
        pool.shutdown();
        if (!pool.awaitTermination(3600, java.util.concurrent.TimeUnit.SECONDS)) {
            log.error("[Phase2a] 部分文件解析超时，强制终止");
            pool.shutdownNow();
        }

        int successFiles = Math.max(0, total - parseEmpty.get() - parseFailed.get());
        log.info("[Phase2a] 阶段结束 | projectId={} | {} / {} | 总文件: {} | 成功: {} | 空图: {} | 失败: {} | 累计节点: {} | 累计边: {}",
                projectId, strategyLabel, graphAlgoName, total, successFiles,
                parseEmpty.get(), parseFailed.get(),
                accumulator.getNodeCount(), accumulator.getRelationshipCount());
        CallGraphParseStats stats = new CallGraphParseStats(
                strategyLabel,
                graphAlgoName,
                total,
                successFiles,
                parseEmpty.get(),
                parseFailed.get(),
                accumulator.getNodeCount(),
                accumulator.getRelationshipCount(),
                failedNames,
                emptyNames);

        logNamedEntryList("Phase2a 空图文件", emptyNames, stats.hasEmptyEntryWarning());
        logNamedEntryList("Phase2a 失败文件", failedNames, true);
        return stats;
    }

    private void persistAccumulator(Long projectId,
                                    CallGraphProgressListener listener,
                                    CallGraphProjectAccumulator accumulator) throws Exception {
        if (listener != null) {
            listener.onProgress(85.0, "文件解析完成，开始写入 Neo4j...");
        }
        if (projectId != null && listener == null) {
            ProgressManager.updateProgressPercent(projectId, 88, "解析完成，写入 Neo4j...");
        }

        try {
            methodCallGraphService.persistProjectCallGraph(projectId, accumulator,
                    new MethodCallGraphService.WriteProgress() {
                        @Override
                        public void onBatch(int doneBatches, int totalBatches, String detail) {
                            if (listener != null && totalBatches > 0) {
                                double pct = 85.0 + (doneBatches * 15.0 / totalBatches);
                                listener.onProgress(pct, detail);
                            }
                        }
                    });
            if (listener != null) {
                listener.onProgress(100.0, "调用图写库完成");
            }
            if (projectId != null && listener == null) {
                ProgressManager.completeProgress(projectId);
            }
            log.info("[Phase2b] 项目 {} 调用图写库成功（方案 A 单写者）", projectId);
        } catch (CallGraphFileSaveException writeEx) {
            if (projectId != null && listener == null) {
                ProgressManager.failProgress(projectId, "Neo4j 写库失败: " + writeEx.getMessage());
            }
            log.error("[Phase2b] 写库失败 projectId={}: {}", projectId, writeEx.getMessage(), writeEx);
            throw writeEx;
        }
    }

    private static void logArtifactInventory(Long projectId, Map<String, byte[]> fileBytesMap) {
        int javaCount = 0;
        int classCount = 0;
        for (String key : fileBytesMap.keySet()) {
            if (key.endsWith(".java")) {
                javaCount++;
            }
            if (key.endsWith(".class")) {
                classCount++;
            }
        }
        log.info("[CallGraph] 制品清单 projectId={} entries={} .java={} .class={}",
                projectId, fileBytesMap.size(), javaCount, classCount);
        if (javaCount > 0 && classCount > 0) {
            log.info("[CallGraph] 检测到混编制品，将按文件类型分流解析 projectId={}", projectId);
        }
    }

    private static void logNamedEntryList(String title, List<String> entries, boolean warnLevel) {
        if (entries == null || entries.isEmpty()) {
            return;
        }
        if (!warnLevel && !log.isDebugEnabled()) {
            log.info("--- {}（共 {} 个，明细已省略）---", title, entries.size());
            return;
        }
        if (warnLevel) {
            log.warn("--- {}（共 {} 个）---", title, entries.size());
        } else {
            log.debug("--- {}（共 {} 个）---", title, entries.size());
        }
        int limit = Math.min(entries.size(), 50);
        for (int i = 0; i < limit; i++) {
            if (warnLevel) {
                log.warn("  ✗ {}", entries.get(i));
            } else {
                log.debug("  ✗ {}", entries.get(i));
            }
        }
        if (entries.size() > limit) {
            if (warnLevel) {
                log.warn("  ... 另有 {} 个未列出", entries.size() - limit);
            } else {
                log.debug("  ... 另有 {} 个未列出", entries.size() - limit);
            }
        }
    }

    private void emitQualityWarningIfNeeded(Long projectId, CallGraphParseStats stats) {
        if (stats == null) {
            return;
        }
        log.info("[CallGraph] 解析汇总 projectId={} {}", projectId, stats.toLogLine());
        if (stats.hasQualityWarning()) {
            log.warn("[CallGraph] 质量告警 projectId={} {} | 建议检查制品类型、language 配置与 JavaSource_graph 开关",
                    projectId, stats.toLogLine());
        }
    }

    private void reportParseProgress(Long projectId, CallGraphProgressListener listener,
            int cur, int total, String message) {
        if (total <= 0) {
            return;
        }
        if (listener != null) {
            double parsePct = (double) cur / total * 100.0;
            listener.onProgress(parsePct, message);
        } else if (projectId != null) {
            double webPct = (double) cur / total * 85.0;
            ProgressManager.updateProgressPercent(projectId, webPct, message);
        }
    }

    private int resolveParseParallelism() {
        int configured = callGraphParallelism > 0 ? callGraphParallelism : 5;
        int cores = Runtime.getRuntime().availableProcessors();
        return Math.max(1, Math.min(configured, Math.max(cores, 1)));
    }
}
