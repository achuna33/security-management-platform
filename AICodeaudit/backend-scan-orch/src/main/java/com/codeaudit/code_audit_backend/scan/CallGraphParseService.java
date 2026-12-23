package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelGraphWriter;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.config.InterfaceImplementationBridgeProperties;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalCallGraphPruner;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalCallGraphUpdateGuard;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalArtifactSubsetBuilder;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFileSaveException;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.code_audit_backend.utils.ProgressManager;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveBlacklistMatcher;
import com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher;
import com.codeaudit.code_audit_backend.utils.archive.DependencyPatternMatcher;
import com.codeaudit.code_audit_backend.utils.archive.DependencyScanFilter;
import com.codeaudit.code_audit_backend.utils.archive.DependencyScanModes;
import com.codeaudit.code_audit_backend.utils.archive.NestedArchiveEntryReader;
import com.codeaudit.code_audit_backend.utils.callgraph.AstInstructionCallGraphAlgorithm;
import com.codeaudit.code_audit_backend.utils.callgraph.InterfaceImplementationBridgeAugmenter;
import com.codeaudit.code_audit_backend.utils.callgraph.JavaParserCallGraphAlgorithm;
import com.codeaudit.code_audit_backend.utils.callgraph.JavaSourceCallGraphAlgorithm;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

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
import java.util.Iterator;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveJars;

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
    static final long MAX_ENTRY_BYTES = 256L * 1024L * 1024L;
    // 依赖入包后制品常态 300MB+（解压后 class 总量更高），总量闸放宽到 2GB（工作量闸，内存由单 entry 上限约束）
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
    private final ScanStageExecutorService scanStageExecutorService;
    private final CallGraphBuildStateService callGraphBuildStateService;
    private final InterfaceImplementationBridgeProperties interfaceImplementationBridgeProperties;

    @Autowired(required = false)
    private FrameworkModelGraphWriter frameworkModelGraphWriter;

    /** 组件忽略名单：命中组件代码不进调用图（scan-orch-app 最小装配时为 null，降级空名单）。 */
    @Autowired(required = false)
    private ComponentIgnoreRuleService componentIgnoreRuleService;

    @Autowired
    public CallGraphParseService(MethodCallGraphService methodCallGraphService,
            EnvVariableService envVariableService,
            ProjectConfigRepository projectConfigRepository,
            UploadArtifactIntegrityService uploadArtifactIntegrityService,
            CallGraphRuntimeConfig callGraphRuntimeConfig,
            MethodRepository methodRepository,
            ScanStageExecutorService scanStageExecutorService,
            CallGraphBuildStateService callGraphBuildStateService,
            InterfaceImplementationBridgeProperties interfaceImplementationBridgeProperties) {
        this.methodCallGraphService = methodCallGraphService;
        this.envVariableService = envVariableService;
        this.projectConfigRepository = projectConfigRepository;
        this.uploadArtifactIntegrityService = uploadArtifactIntegrityService;
        this.callGraphRuntimeConfig = callGraphRuntimeConfig;
        this.methodRepository = methodRepository;
        this.scanStageExecutorService = scanStageExecutorService != null
                ? scanStageExecutorService
                : ScanStageExecutorService.direct();
        this.callGraphBuildStateService = callGraphBuildStateService;
        this.interfaceImplementationBridgeProperties = interfaceImplementationBridgeProperties != null
                ? interfaceImplementationBridgeProperties
                : new InterfaceImplementationBridgeProperties();
    }

    CallGraphParseService(MethodCallGraphService methodCallGraphService,
            EnvVariableService envVariableService,
            ProjectConfigRepository projectConfigRepository,
            UploadArtifactIntegrityService uploadArtifactIntegrityService,
            CallGraphRuntimeConfig callGraphRuntimeConfig,
            MethodRepository methodRepository) {
        this(methodCallGraphService, envVariableService, projectConfigRepository,
                uploadArtifactIntegrityService, callGraphRuntimeConfig, methodRepository,
                ScanStageExecutorService.direct(), null, new InterfaceImplementationBridgeProperties());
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
        return parseCallGraphIncremental(projectId, filename, plan, listener, null);
    }

    public CallGraphParseStats parseCallGraphIncremental(Long projectId,
                                          String filename,
                                          IncrementalScanPlan plan,
                                          CallGraphProgressListener listener,
                                          ScanOptions scanOptions) throws Exception {
        if (projectId == null || plan == null || !plan.isIncremental()) {
            return parseCallGraph(projectId, filename, listener, scanOptions);
        }
        Path artifactPath = resolveUploadedArtifactPath(filename);
        if (artifactPath == null) {
            throw new IllegalStateException("上传制品不存在: " + filename);
        }
        assertArtifactIntegrity(artifactPath, filename, projectId);

        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        boolean includeDependencyCode = DependencyScanPolicy.includesDependencyCode(scanOptions, projectConfig);
        List<String> blackList = loadBlackList(projectId, scanOptions, projectConfig, includeDependencyCode);
        DependencyScanFilter depScanFilter = loadDependencyScanFilter(projectConfig);
        Map<String, byte[]> fileBytesMap;
        if (Files.isDirectory(artifactPath)) {
            fileBytesMap = readDirectoryEntries(artifactPath, blackList, depScanFilter);
        } else {
            int unpackDepth = DependencyScanPolicy.effectiveArchiveDepth(
                    callGraphRuntimeConfig.resolvedUnpackMaxDepth(), includeDependencyCode);
            fileBytesMap = readZipEntries(artifactPath.toFile(), blackList, unpackDepth);
            fileBytesMap.entrySet().removeIf(entry -> DependencyScanFilter.isDependencyEntry(entry.getKey())
                    && depScanFilter.skip(entry.getKey()));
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

        ParseSplitResult parsed = parseArtifactSplitWithoutPersist(split, projectId, listener,
                withSameSimpleNameCollisions(fileBytesMap, subset));
        assertIncrementalParseSucceeded(projectId, parsed.stats);

        persistIncrementalCallGraph(projectId, listener, parsed.accumulator,
                classesToReplace, plan.getDeletedFiles(), parsed.globalDeclarationIndex);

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

    /**
     * TODO-195(B4)：同名碰撞补扫——增量子集只含变更文件，若制品里其他包还有同名类
     * （Java 顶层类名 = 文件名，按条目名即可免费探测），全局声明索引的简名唯一性
     * 就是伪唯一（只登记了子集里那一个）。把未变更的同名条目一并补进预扫描输入，
     * 使歧义守卫看到全部候选；解析范围仍只有子集（成本只增补扫的碰撞文件）。
     */
    static Map<String, byte[]> withSameSimpleNameCollisions(Map<String, byte[]> fullMap,
                                                            Map<String, byte[]> subset) {
        if (fullMap == null || subset == null || subset.isEmpty() || fullMap.size() <= subset.size()) {
            return subset;
        }
        java.util.Set<String> subsetSimpleNames = new java.util.HashSet<String>();
        for (String entry : subset.keySet()) {
            String simple = entrySimpleTypeName(entry);
            if (simple != null) {
                subsetSimpleNames.add(simple);
            }
        }
        if (subsetSimpleNames.isEmpty()) {
            return subset;
        }
        Map<String, byte[]> prescanMap = new java.util.LinkedHashMap<String, byte[]>(subset);
        int supplemented = 0;
        for (Map.Entry<String, byte[]> entry : fullMap.entrySet()) {
            if (subset.containsKey(entry.getKey())) {
                continue;
            }
            String simple = entrySimpleTypeName(entry.getKey());
            if (simple != null && subsetSimpleNames.contains(simple)) {
                prescanMap.put(entry.getKey(), entry.getValue());
                supplemented++;
            }
        }
        if (supplemented > 0) {
            log.info("增量调用图：同名碰撞补扫 {} 个未变更条目进预扫描索引（子集简名={}）",
                    supplemented, subsetSimpleNames);
        }
        return prescanMap;
    }

    /** 条目名 → 顶层类型简名（仅 .java/.class；其他类型返回 null）。 */
    private static String entrySimpleTypeName(String entryName) {
        if (entryName == null) {
            return null;
        }
        String normalized = entryName.replace('\\', '/');
        String base = normalized.endsWith(".java")
                ? normalized.substring(0, normalized.length() - 5)
                : normalized.endsWith(".class")
                ? normalized.substring(0, normalized.length() - 6)
                : null;
        if (base == null) {
            return null;
        }
        int slash = base.lastIndexOf('/');
        String name = slash >= 0 ? base.substring(slash + 1) : base;
        return name.isEmpty() || name.contains("$") ? null : name;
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
        private final Map<String, String> globalDeclarationIndex;

        ParseSplitResult(CallGraphParseStats stats,
                         CallGraphProjectAccumulator accumulator,
                         Map<String, String> globalDeclarationIndex) {
            this.stats = stats;
            this.accumulator = accumulator;
            this.globalDeclarationIndex = globalDeclarationIndex;
        }
    }

    private ParseSplitResult parseArtifactSplitWithoutPersist(CallGraphArtifactSplit split,
                                                              Long projectId,
                                                              CallGraphProgressListener listener) throws Exception {
        return parseArtifactSplitWithoutPersist(split, projectId, listener, null);
    }

    /**
     * TODO-195(B4)：prescanFiles 覆盖预扫描输入（可为 null = 用解析文件自身）——
     * 增量模式传入"子集 + 同名碰撞补扫条目"，使全局声明索引的简名歧义守卫看到全部候选。
     */
    private ParseSplitResult parseArtifactSplitWithoutPersist(CallGraphArtifactSplit split,
                                                              Long projectId,
                                                              CallGraphProgressListener listener,
                                                              Map<String, byte[]> prescanFiles) throws Exception {
        switch (split.getMode()) {
            case SOURCE_ONLY:
                log.info("[java源码] 规范化后 .java 文件数: {}", split.getJavaFiles().size());
                return parseJavaSourceWithoutPersist(split.getJavaFiles(), projectId, listener,
                        prescanFiles != null ? prescanFiles : split.getJavaFiles());
            case BYTECODE_ONLY:
                return parseBytecodeWithoutPersist(split.getClassFiles(), projectId, listener,
                        prescanFiles != null ? prescanFiles : split.getClassFiles());
            case MIXED:
                return parseMixedWithoutPersist(split, projectId, listener, prescanFiles);
            default:
                throw new IllegalStateException("未知调用图分流模式: " + split.getMode());
        }
    }

    private ParseSplitResult parseJavaSourceWithoutPersist(Map<String, byte[]> fileBytesMap,
                                                           Long projectId,
                                                           CallGraphProgressListener listener) throws Exception {
        return parseJavaSourceWithoutPersist(fileBytesMap, projectId, listener, fileBytesMap);
    }

    private ParseSplitResult parseJavaSourceWithoutPersist(Map<String, byte[]> fileBytesMap,
                                                           Long projectId,
                                                           CallGraphProgressListener listener,
                                                           Map<String, byte[]> prescanFiles) throws Exception {
        List<String> javaEntries = new ArrayList<String>(fileBytesMap.keySet());
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(prescanFiles);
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
        return new ParseSplitResult(stats, accumulator, sharedGlobalIndex);
    }

    private ParseSplitResult parseBytecodeWithoutPersist(Map<String, byte[]> fileBytesMap,
                                                         Long projectId,
                                                         CallGraphProgressListener listener) throws Exception {
        return parseBytecodeWithoutPersist(fileBytesMap, projectId, listener, fileBytesMap);
    }

    private ParseSplitResult parseBytecodeWithoutPersist(Map<String, byte[]> fileBytesMap,
                                                         Long projectId,
                                                         CallGraphProgressListener listener,
                                                         Map<String, byte[]> prescanFiles) throws Exception {
        List<String> classEntries = new ArrayList<String>(fileBytesMap.keySet());
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(prescanFiles);
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        ParseProgressScope progressScope = new ParseProgressScope(projectId, listener, classEntries.size());
        CallGraphParseStats stats = runParsePhase(
                classEntries,
                fileBytesMap,
                projectId,
                parseProcessorForBytecode(sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "增量-字节码",
                "ASM",
                accumulator,
                progressScope);
        return new ParseSplitResult(stats, accumulator, sharedGlobalIndex);
    }

    private ParseSplitResult parseMixedWithoutPersist(CallGraphArtifactSplit split,
                                                      Long projectId,
                                                      CallGraphProgressListener listener) throws Exception {
        return parseMixedWithoutPersist(split, projectId, listener, null);
    }

    private ParseSplitResult parseMixedWithoutPersist(CallGraphArtifactSplit split,
                                                      Long projectId,
                                                      CallGraphProgressListener listener,
                                                      Map<String, byte[]> prescanFiles) throws Exception {
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        final JavaSourceCallGraphAlgorithm algorithm = resolveJavaSourceCallGraphAlgorithm();
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(
                        prescanFiles != null ? prescanFiles : combineSplitFiles(split));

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
                parseProcessorForBytecode(sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "增量-混编-字节码",
                "ASM",
                accumulator,
                progressScope);

        String algoLabel = algorithm.name() + "+ASM";
        CallGraphParseStats merged = CallGraphParseStats.merge(
                javaStats, classStats, "增量-混编（java+class）", algoLabel,
                accumulator.getNodeCount(), accumulator.getRelationshipCount());
        return new ParseSplitResult(merged, accumulator, sharedGlobalIndex);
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
                                             List<String> deletedFilePaths,
                                             Map<String, String> globalDeclarationIndex) throws Exception {
        persistAccumulator(projectId, listener, accumulator, null, globalDeclarationIndex);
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
        return parseCallGraph(projectId, filename, listener, null);
    }

    public CallGraphParseStats parseCallGraph(Long projectId,
                                              String filename,
                                              CallGraphProgressListener listener,
                                              ScanOptions scanOptions) throws Exception {
        Path artifactPath = resolveUploadedArtifactPath(filename);
        if (artifactPath == null) {
            Path primary = Paths.get(uploadFilePath).resolve(filename == null ? "" : filename.replace("\\", "/"))
                    .normalize();
            throw new IllegalStateException(
                    "上传文件/目录不存在或已被删除，请重新操作后再解析。配置路径: " + primary.toAbsolutePath());
        }

        assertArtifactIntegrity(artifactPath, filename, projectId);

        ProjectConfig projectConfig = projectId != null ? projectConfigRepository.findByProjectId(projectId) : null;
        boolean includeDependencyCode = DependencyScanPolicy.includesDependencyCode(scanOptions, projectConfig);
        List<String> blackList = loadBlackList(projectId, scanOptions, projectConfig, includeDependencyCode);
        DependencyScanFilter depScanFilter = loadDependencyScanFilter(projectConfig);

        Map<String, byte[]> fileBytesMap;
        int unpackDepth = DependencyScanPolicy.effectiveArchiveDepth(
                callGraphRuntimeConfig.resolvedUnpackMaxDepth(), includeDependencyCode);
        if (Files.isDirectory(artifactPath)) {
            fileBytesMap = readDirectoryEntries(artifactPath, blackList, depScanFilter);
            log.info("源码目录读取完成，共 {} 个文件", fileBytesMap.size());
            String language = resolveProjectLanguage(projectId);
            log.info("项目 [{}] language={}", projectId, language);
            logArtifactInventory(projectId, fileBytesMap);
            CallGraphArtifactSplit split = CallGraphArtifactSplit.split(fileBytesMap, language);
            logSplitDecision(projectId, split, language);
            String graphBuildId = newGraphBuildId(projectId);
            markGraphBuildRunning(projectId, graphBuildId);
            try {
                CallGraphParseStats stats = dispatchArtifactSplit(split, projectId, listener, graphBuildId);
                markGraphBuildFinished(projectId, graphBuildId, stats);
                persistFrameworkModelEdges(projectId);
                emitQualityWarningIfNeeded(projectId, stats);
                return stats;
            } catch (Exception e) {
                markGraphBuildFailed(projectId, graphBuildId, e);
                throw e;
            }
        } else {
            // ZIP/JAR/WAR：流式解析（内存优化阶段 2），避免整个制品装入堆
            log.info("ZIP/JAR 流式解析启动 projectId={} 解包层数={} 依赖代码分析={}", projectId, unpackDepth, includeDependencyCode);
            String language = resolveProjectLanguage(projectId);
            String graphBuildId = newGraphBuildId(projectId);
            markGraphBuildRunning(projectId, graphBuildId);
            try {
                CallGraphParseStats stats = parseArtifactStreaming(
                        artifactPath.toFile(), blackList, unpackDepth, projectId, listener, graphBuildId, language);
                markGraphBuildFinished(projectId, graphBuildId, stats);
                persistFrameworkModelEdges(projectId);
                emitQualityWarningIfNeeded(projectId, stats);
                return stats;
            } catch (Exception e) {
                markGraphBuildFailed(projectId, graphBuildId, e);
                throw e;
            }
        }
    }

    private String newGraphBuildId(Long projectId) {
        return "project-" + projectId + "-" + UUID.randomUUID().toString();
    }

    private void markGraphBuildRunning(Long projectId, String graphBuildId) {
        if (callGraphBuildStateService != null) {
            callGraphBuildStateService.markRunning(projectId, graphBuildId);
        }
    }

    private void markGraphBuildFinished(Long projectId, String graphBuildId, CallGraphParseStats stats) {
        if (callGraphBuildStateService != null) {
            callGraphBuildStateService.markFinished(projectId, graphBuildId, stats);
        }
    }

    private void persistFrameworkModelEdges(Long projectId) {
        if (frameworkModelGraphWriter == null || projectId == null) {
            return;
        }
        try {
            frameworkModelGraphWriter.persist(projectId);
        } catch (Exception e) {
            log.warn("框架模型合成边写入跳过 projectId={} reason={}", projectId, e.getMessage());
        }
    }

    private void markGraphBuildFailed(Long projectId, String graphBuildId, Exception e) {
        if (callGraphBuildStateService != null) {
            callGraphBuildStateService.markFailed(projectId, graphBuildId, e);
        }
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
                                                      CallGraphProgressListener listener,
                                                      String graphBuildId) throws Exception {
        switch (split.getMode()) {
            case SOURCE_ONLY:
                log.info("[java源码] 规范化后 .java 文件数: {}", split.getJavaFiles().size());
                return processJavaSourceStrategy(split.getJavaFiles(), projectId, listener, graphBuildId);
            case BYTECODE_ONLY:
                return processBytecodeStrategy(split.getClassFiles(), projectId, listener, graphBuildId);
            case MIXED:
                return processMixedStrategy(split, projectId, listener, graphBuildId);
            default:
                throw new IllegalStateException("未知调用图分流模式: " + split.getMode());
        }
    }

    private CallGraphParseStats processMixedStrategy(CallGraphArtifactSplit split,
                                                   Long projectId,
                                                   CallGraphProgressListener listener,
                                                   String graphBuildId) throws Exception {
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        final JavaSourceCallGraphAlgorithm algorithm = resolveJavaSourceCallGraphAlgorithm();
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(combineSplitFiles(split));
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
                parseProcessorForBytecode(sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled,
                "混编-字节码",
                "ASM",
                accumulator,
                progressScope);

        CallGraphParseStats merged = CallGraphParseStats.merge(javaStats, classStats,
                "混编（java+class）", algorithm.name() + "+ASM",
                accumulator.getNodeCount(), accumulator.getRelationshipCount());
        if (skipEmptyJavaCallGraphWrite(merged, projectId, graphBuildId, null)) {
            return merged;
        }
        assertFullBuildParseSucceeded(graphBuildId, projectId, merged);
        persistAccumulator(projectId, listener, accumulator, graphBuildId, sharedGlobalIndex);

        return merged;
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
        return parseProcessorForBytecode(Collections.<String, String>emptyMap(), projectId, printGraphLogEnabled);
    }

    private FileParseProcessor parseProcessorForBytecode(final Map<String, String> sharedGlobalIndex,
                                                         final Long projectId,
                                                         final boolean printGraphLogEnabled) {
        return new FileParseProcessor() {
            @Override
            public CallGraphFilePayload parse(String entryName, byte[] fileBytes, String className) {
                MethodCallGraphGenerator generator = new MethodCallGraphGenerator(sharedGlobalIndex);
                return methodCallGraphService.parseCallGraphFile(
                        entryName, generator, fileBytes, className, projectId, printGraphLogEnabled);
            }
        };
    }

    private CallGraphParseStats processJavaSourceStrategy(Map<String, byte[]> fileBytesMap, Long projectId,
            CallGraphProgressListener listener, String graphBuildId) throws Exception {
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
                printGraphLogEnabled, "java源码", algorithm.name(), graphBuildId, sharedGlobalIndex);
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
            CallGraphProgressListener listener, String graphBuildId) throws Exception {
        List<String> classEntries = new ArrayList<String>();
        for (String name : fileBytesMap.keySet()) {
            if (name.endsWith(".class")) {
                classEntries.add(name);
            }
        }
        log.info("[Java字节码] 共 {} 个 .class 文件", classEntries.size());
        final boolean printGraphLogEnabled = isPrintGraphLogEnabled();
        final Map<String, String> sharedGlobalIndex =
                methodCallGraphService.preScanAllDeclarations(fileBytesMap);

        return runParseThenPersistPipeline(classEntries, fileBytesMap, projectId, listener,
                parseProcessorForBytecode(sharedGlobalIndex, projectId, printGraphLogEnabled),
                printGraphLogEnabled, "字节码（ASM）", "ASM", graphBuildId, sharedGlobalIndex);
    }

    private static Map<String, byte[]> combineSplitFiles(CallGraphArtifactSplit split) {
        Map<String, byte[]> combined = new HashMap<String, byte[]>();
        if (split != null) {
            combined.putAll(split.getJavaFiles());
            combined.putAll(split.getClassFiles());
        }
        return combined;
    }

    private List<String> loadBlackList(Long projectId) {
        ProjectConfig projectConfig = projectId != null ? projectConfigRepository.findByProjectId(projectId) : null;
        boolean includeDependencyCode = DependencyScanPolicy.includesDependencyCode(null, projectConfig);
        return loadBlackList(projectId, null, projectConfig, includeDependencyCode);
    }

    private List<String> loadBlackList(Long projectId,
                                       ScanOptions scanOptions,
                                       ProjectConfig projectConfig,
                                       boolean includeDependencyCode) {
        List<String> raw = envVariableService.getValueAsList("Unzip_file_blackList");
        List<String> blackList = new ArrayList<String>();
        for (String item : raw) {
            addBlacklistPrefix(blackList, item);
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
            log.info("[黑名单] 项目 [{}] 未开启组件漏洞扫描，已排除依赖目录和嵌套归档", projectId);
            // 盲区声明（TODO-142 待办②）：依赖目录不进图 = 其方法节点不存在，
            // 途经依赖内部的调用链结构性断链（漏报边界），finding 为空不代表该路径安全
            log.warn("[BLIND_SPOT] projectId={} 依赖目录前缀 {} 未纳入调用图：链路途经依赖内部类时将不可达"
                    + "（开启组件漏洞扫描可消除该盲区）", projectId, java.util.Arrays.toString(DEPENDENCY_BLACKLIST_PREFIXES));
        }
        // 组件忽略名单的目录前缀并入黑名单（批量/嵌套归档路径统一生效；jar 名主干由流式回调另行拦截）；
        // CUSTOM 白名单模式下忽略名单不参与（白名单即完整规则）
        boolean customMode = projectConfig != null
                && DependencyScanModes.isCustom(projectConfig.getDependencyScanMode());
        if (!customMode) {
            ComponentIgnoreMatcher componentIgnoreMatcher = loadComponentIgnoreMatcher();
            if (!componentIgnoreMatcher.directoryPrefixes().isEmpty()) {
                // 盲区声明（TODO-142 待办②）：被忽略组件处于链中间时（如公司公共库封装 sink），
                // 链静默消失且无 finding——用户配置导致的合规漏报边界必须可观测
                log.warn("[BLIND_SPOT] projectId={} 组件忽略名单目录前缀 {} 已并入黑名单：被忽略组件内的方法节点不存在，"
                        + "途经链路将静默断链", projectId, componentIgnoreMatcher.directoryPrefixes());
            }
            for (String prefix : componentIgnoreMatcher.directoryPrefixes()) {
                addBlacklistPrefix(blackList, prefix);
            }
        }
        if (!blackList.isEmpty()) {
            log.info("[黑名单] 已加载 {} 个目录: {}", blackList.size(), blackList);
        }
        return blackList;
    }

    /** 组件忽略名单匹配器；服务缺失（最小装配）或加载失败时降级为空名单。 */
    private ComponentIgnoreMatcher loadComponentIgnoreMatcher() {
        if (componentIgnoreRuleService == null) {
            return ComponentIgnoreMatcher.empty();
        }
        try {
            return ComponentIgnoreMatcher.fromRules(componentIgnoreRuleService.findEnabledEntries());
        } catch (Exception ex) {
            log.warn("[调用图] 组件忽略名单加载失败，本次按无名单继续: {}", ex.getMessage());
            return ComponentIgnoreMatcher.empty();
        }
    }

    /** 依赖代码扫描过滤器：ALL=忽略名单排除；CUSTOM=白名单（analyzeDependencyCode 开启时生效）。 */
    private DependencyScanFilter loadDependencyScanFilter(ProjectConfig projectConfig) {
        if (projectConfig != null
                && DependencyScanModes.isCustom(projectConfig.getDependencyScanMode())) {
            return DependencyScanFilter.custom(
                    DependencyPatternMatcher.fromLines(projectConfig.getDependencyCustomPatterns()));
        }
        return DependencyScanFilter.all(loadComponentIgnoreMatcher());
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

    Map<String, byte[]> readDirectoryEntries(Path rootDir, List<String> blackList) throws Exception {
        return readDirectoryEntries(rootDir, blackList, DependencyScanFilter.all(ComponentIgnoreMatcher.empty()),
                MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
    }

    Map<String, byte[]> readDirectoryEntries(Path rootDir, List<String> blackList,
                                             DependencyScanFilter depScanFilter) throws Exception {
        return readDirectoryEntries(rootDir, blackList, depScanFilter, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
    }

    Map<String, byte[]> readDirectoryEntries(Path rootDir,
                                             List<String> blackList,
                                             DependencyScanFilter depScanFilter,
                                             long maxEntryBytes,
                                             long maxTotalBytes) throws Exception {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        long entryLimit = normalizeReadLimit(maxEntryBytes);
        long totalLimit = normalizeReadLimit(maxTotalBytes);
        long totalBytes = 0L;
        try (Stream<Path> files = Files.walk(rootDir)) {
            Iterator<Path> iterator = files.filter(Files::isRegularFile).iterator();
            while (iterator.hasNext()) {
                Path file = iterator.next();
                String relativePath = rootDir.relativize(file).toString().replace('\\', '/');
                if (!relativePath.endsWith(".class") && !relativePath.endsWith(".java")) {
                    continue;
                }
                if (DependencyScanFilter.isDependencyEntry(relativePath) && depScanFilter.skip(relativePath)) {
                    log.debug("[依赖过滤] 跳过: {}", relativePath);
                    continue;
                }
                if (ArchiveBlacklistMatcher.matches(relativePath, blackList)) {
                    log.debug("[黑名单] 跳过: {}", relativePath);
                    continue;
                }
                long size = Files.size(file);
                if (size > entryLimit) {
                    throw new IOException("call graph entry exceeds max size: " + relativePath);
                }
                totalBytes += size;
                if (totalBytes > totalLimit) {
                    throw new IOException("call graph entries exceed total max size: " + totalLimit);
                }
                result.put(relativePath, Files.readAllBytes(file));
            }
        }
        return result;
    }

    private long normalizeReadLimit(long value) {
        return Math.max(1L, value);
    }

    /**
     * 流式解析制品调用图（内存优化阶段 2）。
     *
     * <p>替代原有 {@code readZipEntries → CallGraphArtifactSplit.split → dispatchArtifactSplit}
     * 批量流程：不把整个制品装入 {@code Map<String, byte[]>}，改为两遍流式扫描：
     * <ol>
     *   <li>第一遍（预扫）：收集 .java 路径映射与全局声明索引，内容按需暂存
     *   <li>第二遍（解析）：逐文件解析、立即并入 accumulator，单文件 byte[] 在回调返回后可 GC
     * </ol>
     *
     * <p>当制品是目录时退回批量路径（目录场景文件已在磁盘，不占额外堆内存）。
     */
    private CallGraphParseStats parseArtifactStreaming(File artifactFile,
                                                       List<String> blackList,
                                                       int maxUnpackDepth,
                                                       Long projectId,
                                                       CallGraphProgressListener listener,
                                                       String graphBuildId,
                                                       String projectLanguage) throws Exception {
        ProjectConfig streamConfig = projectId != null
                ? projectConfigRepository.findByProjectId(projectId) : null;
        final DependencyScanFilter depScanFilter = loadDependencyScanFilter(streamConfig);
        if (artifactFile.isDirectory()) {
            // 目录制品：文件在磁盘，不占额外堆内存，维持原有批量路径
            Map<String, byte[]> raw = readDirectoryEntries(artifactFile.toPath(), blackList, depScanFilter);
            CallGraphArtifactSplit split = CallGraphArtifactSplit.split(raw, projectLanguage);
            logSplitDecision(projectId, split, projectLanguage);
            return dispatchArtifactSplit(split, projectId, listener, graphBuildId);
        }

        final JavaSourceCallGraphAlgorithm algorithm = resolveJavaSourceCallGraphAlgorithm();
        final boolean printLog = isPrintGraphLogEnabled();
        final CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        // 依赖代码扫描过滤：ALL=忽略名单（jar 名主干在此拦截，目录前缀已并入 blackList）；CUSTOM=白名单
        final DependencyScanFilter dependencyScanFilter = depScanFilter;

        // 第一遍：预扫全部声明，构建 sharedGlobalIndex。
        // 四遍流式预扫/解析都在流水线线程上单线程执行（纯 CPU 循环，中断不生效），
        // 节流取消探针保证标记式取消在流式过程中也能秒级中止
        final CancelProbeThrottle cancelProbe = new CancelProbeThrottle();
        final com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator preScanGen =
                new com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator();
        NestedArchiveEntryReader.processEntriesStreaming(
                artifactFile,
                new StreamingFileCallback() {
                    @Override
                    public void onFile(String path, byte[] bytes) {
                        cancelProbe.tick();
                        if (DependencyScanFilter.isDependencyEntry(path) && dependencyScanFilter.skip(path)) {
                            return;
                        }
                        if (ArchiveBlacklistMatcher.matches(path, blackList)) {
                            return;
                        }
                        if (path.endsWith(".java")) {
                            String cn = path.replace(".java", "").replace('/', '.')
                                    .replaceFirst("^BOOT-INF\\.classes\\.", "");
                            preScanGen.preScanDeclarations(bytes, cn);
                        } else if (path.endsWith(".class")) {
                            String cn = path.replace(".class", "").replace('/', '.')
                                    .replaceFirst("^BOOT-INF\\.classes\\.", "");
                            preScanGen.preScanClassDeclarations(bytes, cn);
                        }
                    }
                },
                maxUnpackDepth,
                (int) MAX_ENTRY_BYTES,
                MAX_TOTAL_BYTES);

        // 补登记源码类型关系（通配符 import 需要全部类型可见后才能解析）
        NestedArchiveEntryReader.processEntriesStreaming(
                artifactFile,
                new StreamingFileCallback() {
                    @Override
                    public void onFile(String path, byte[] bytes) {
                        cancelProbe.tick();
                        if ((DependencyScanFilter.isDependencyEntry(path) && dependencyScanFilter.skip(path))
                                || ArchiveBlacklistMatcher.matches(path, blackList) || !path.endsWith(".java")) {
                            return;
                        }
                        String cn = path.replace(".java", "").replace('/', '.')
                                .replaceFirst("^BOOT-INF\\.classes\\.", "");
                        preScanGen.preScanSourceTypeRelations(bytes, cn);
                    }
                },
                maxUnpackDepth,
                (int) MAX_ENTRY_BYTES,
                MAX_TOTAL_BYTES);

        // 第三遍：登记源码方法/构造器声明——单一 id 构造路径迁移第 3 步把方法登记从
        // preScanDeclarations 抽到独立的 preScanSourceMethodDeclarations（buildJavaMethodKey
        // 经 JvmMethodIds 的索引解析回调依赖完整类型索引），内存版 preScanAllDeclarations
        // 已补第三遍，但本流式管线漏了——流式索引从此只剩类型条目（~656/3352），
        // Phase2 的声明 arity 回退（resolveDeclaredDispatchTarget）全 miss，调用边全部
        // 悬挂到推断幽灵签名上（AVUL-SAST-00022003 幽灵重载在流式路径复发，2026-11-21
        // 任务 678-681 实证）。此处与内存版三遍语义对齐。
        NestedArchiveEntryReader.processEntriesStreaming(
                artifactFile,
                new StreamingFileCallback() {
                    @Override
                    public void onFile(String path, byte[] bytes) {
                        cancelProbe.tick();
                        if ((DependencyScanFilter.isDependencyEntry(path) && dependencyScanFilter.skip(path))
                                || ArchiveBlacklistMatcher.matches(path, blackList) || !path.endsWith(".java")) {
                            return;
                        }
                        String cn = path.replace(".java", "").replace('/', '.')
                                .replaceFirst("^BOOT-INF\\.classes\\.", "");
                        preScanGen.preScanSourceMethodDeclarations(bytes, cn);
                    }
                },
                maxUnpackDepth,
                (int) MAX_ENTRY_BYTES,
                MAX_TOTAL_BYTES);

        final Map<String, String> sharedGlobalIndex = preScanGen.getGlobalDeclarationIndex();
        log.info("[Phase1-streaming] 预扫完成 projectId={} 声明条目数={}", projectId, sharedGlobalIndex.size());

        // 构建流式处理器，注入真实解析器
        final CallGraphFileParser sourceParser = parseProcessorForSource(algorithm, sharedGlobalIndex, projectId, printLog);
        final CallGraphFileParser bytecodeParser = parseProcessorForBytecode(sharedGlobalIndex, projectId, printLog);
        final StreamingCallGraphProcessor processor =
                new StreamingCallGraphProcessor(accumulator, sourceParser, bytecodeParser);

        // 第二遍预扫（仅收集路径映射，不解析）
        NestedArchiveEntryReader.processEntriesStreaming(
                artifactFile,
                new StreamingFileCallback() {
                    @Override
                    public void onFile(String path, byte[] bytes) {
                        cancelProbe.tick();
                        if (DependencyScanFilter.isDependencyEntry(path) && dependencyScanFilter.skip(path)) {
                            return;
                        }
                        if (ArchiveBlacklistMatcher.matches(path, blackList)) {
                            return;
                        }
                        processor.onPreScanFile(path, bytes);
                    }
                    @Override
                    public void onComplete() {
                        processor.onPreScanComplete();
                    }
                },
                maxUnpackDepth,
                (int) MAX_ENTRY_BYTES,
                MAX_TOTAL_BYTES);

        // 第三遍：真正解析
        final java.util.concurrent.atomic.AtomicInteger success = new java.util.concurrent.atomic.AtomicInteger();
        final java.util.concurrent.atomic.AtomicInteger failed = new java.util.concurrent.atomic.AtomicInteger();
        final java.util.concurrent.atomic.AtomicInteger empty = new java.util.concurrent.atomic.AtomicInteger();
        final java.util.List<String> failedEntries =
                java.util.Collections.synchronizedList(new java.util.ArrayList<String>());

        NestedArchiveEntryReader.processEntriesStreaming(
                artifactFile,
                new StreamingFileCallback() {
                    @Override
                    public void onFile(String path, byte[] bytes) {
                        cancelProbe.tick();
                        if (DependencyScanFilter.isDependencyEntry(path) && dependencyScanFilter.skip(path)) {
                            return;
                        }
                        if (ArchiveBlacklistMatcher.matches(path, blackList)) {
                            return;
                        }
                        try {
                            processor.onParseFile(path, bytes);
                            success.incrementAndGet();
                        } catch (ScanCancelledException cancel) {
                            // 取消不是条目失败：直接中止整个流式解析
                            throw cancel;
                        } catch (Exception e) {
                            failed.incrementAndGet();
                            failedEntries.add(path + "  [" + e.getClass().getSimpleName() + ": " + e.getMessage() + "]");
                            log.warn("[Phase2-streaming] 解析失败 projectId={} path={}: {}", projectId, path, e.getMessage());
                        }
                    }
                    @Override
                    public void onComplete() {
                        processor.onParseComplete();
                    }
                },
                maxUnpackDepth,
                (int) MAX_ENTRY_BYTES,
                MAX_TOTAL_BYTES);

        String algoName = algorithm.name() + (sharedGlobalIndex.isEmpty() ? "+ASM" : "");
        CallGraphParseStats stats = new CallGraphParseStats(
                "streaming", algoName,
                success.get() + failed.get() + empty.get(),
                success.get(), empty.get(), failed.get(),
                accumulator.getNodeCount(), accumulator.getRelationshipCount(),
                failedEntries, java.util.Collections.emptyList());

        if (skipEmptyJavaCallGraphWrite(stats, projectId, graphBuildId, projectLanguage)) {
            return stats;
        }
        assertFullBuildParseSucceeded(graphBuildId, projectId, stats);
        persistAccumulator(projectId, listener, accumulator, graphBuildId, sharedGlobalIndex);
        return stats;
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
        try (java.util.zip.ZipFile jar = ArchiveJars.open(jarFile)) {
            java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                java.util.zip.ZipEntry entry = entries.nextElement();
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

    private interface FileParseProcessor extends CallGraphFileParser {
        // unified with CallGraphFileParser so both paths share one functional interface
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
            String graphAlgoName,
            String graphBuildId,
            Map<String, String> globalDeclarationIndex) throws Exception {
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
        if (skipEmptyJavaCallGraphWrite(stats, projectId, graphBuildId, null)) {
            return stats;
        }
        assertFullBuildParseSucceeded(graphBuildId, projectId, stats);
        persistAccumulator(projectId, listener, accumulator, graphBuildId, globalDeclarationIndex);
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

    /**
     * 流式单线程预扫/解析期间的取消探针节流器：每 {@value #CANCEL_PROBE_INTERVAL} 个
     * entry 检查一次（探针绑定线程上为 DB 标记查询，须限频；未绑定时仅感知线程中断）。
     */
    static final class CancelProbeThrottle {
        private int seen;

        void tick() {
            if (++seen >= CANCEL_PROBE_INTERVAL) {
                seen = 0;
                Neo4jCancellationGuard.throwIfCancelled();
            }
        }
    }

    private static final int CANCEL_PROBE_INTERVAL = 256;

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

        int parallelism = resolveParseParallelism();
        log.info("[Phase2a] 开始共享线程池解析（{} / {}），共 {} 个文件，parallelism={}",
                strategyLabel, graphAlgoName, total, parallelism);
        List<Runnable> tasks = new ArrayList<Runnable>();
        for (String entryName : entries) {
            tasks.add(MdcUtils.wrap(new Runnable() {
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
        boolean completed = scanStageExecutorService.invokeAll(
                ScanStageExecutorService.Stage.CALL_GRAPH,
                tasks,
                parallelism,
                3600,
                java.util.concurrent.TimeUnit.SECONDS);
        if (!completed) {
            log.error("[Phase2a] 部分文件解析超时，强制终止");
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
        persistAccumulator(projectId, listener, accumulator, null, null);
    }

    private void persistAccumulator(Long projectId,
                                    CallGraphProgressListener listener,
                                    CallGraphProjectAccumulator accumulator,
                                    String graphBuildId) throws Exception {
        persistAccumulator(projectId, listener, accumulator, graphBuildId, null);
    }

    private void persistAccumulator(Long projectId,
                                    CallGraphProgressListener listener,
                                    CallGraphProjectAccumulator accumulator,
                                    String graphBuildId,
                                    Map<String, String> globalDeclarationIndex) throws Exception {
        if (interfaceImplementationBridgeProperties.isProjectAugmentEnabled()
                && globalDeclarationIndex != null
                && !globalDeclarationIndex.isEmpty()
                && projectId != null
                && accumulator != null
                && !accumulator.isEmpty()) {
            InterfaceImplementationBridgeAugmenter.augment(
                    accumulator,
                    globalDeclarationIndex,
                    projectId,
                    interfaceImplementationBridgeProperties.getMaxTargetsPerCallSite());
        }
        if (StringUtils.hasText(graphBuildId)
                && (accumulator == null || accumulator.isEmpty())) {
            throw new CallGraphFileSaveException(
                    "project-" + projectId,
                    projectId,
                    "全量调用图解析结果为空，保留现有调用图，拒绝覆盖");
        }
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
                    },
                    graphBuildId);
            if (StringUtils.hasText(graphBuildId)) {
                methodCallGraphService.cleanupProjectGraphBuild(projectId, graphBuildId);
            }
            if (listener != null) {
                listener.onProgress(100.0, "调用图写库完成");
            }
            if (projectId != null && listener == null) {
                ProgressManager.completeProgress(projectId);
            }
            log.info("[Phase2b] 项目 {} 调用图写库成功（方案 A 单写者）", projectId);
        } catch (Exception writeEx) {
            if (StringUtils.hasText(graphBuildId)) {
                try {
                    methodCallGraphService.rollbackProjectGraphBuild(projectId, graphBuildId);
                } catch (Exception rollbackEx) {
                    writeEx.addSuppressed(rollbackEx);
                    log.error("[Phase2b] 失败构建回滚失败 projectId={} graphBuildId={}: {}",
                            projectId, graphBuildId, rollbackEx.getMessage(), rollbackEx);
                }
            }
            if (projectId != null && listener == null) {
                ProgressManager.failProgress(projectId, "Neo4j 写库失败: " + writeEx.getMessage());
            }
            log.error("[Phase2b] 写库失败 projectId={}: {}", projectId, writeEx.getMessage(), writeEx);
            if (writeEx instanceof CallGraphFileSaveException) {
                throw (CallGraphFileSaveException) writeEx;
            }
            throw writeEx;
        }
    }

    private void assertFullBuildParseSucceeded(String graphBuildId,
                                               Long projectId,
                                               CallGraphParseStats stats) {
        if (StringUtils.hasText(graphBuildId) && stats != null && !stats.isComplete()) {
            throw new CallGraphFileSaveException(
                    "project-" + projectId,
                    projectId,
                    "全量调用图解析不完整，保留现有调用图: " + stats.toLogLine());
        }
    }

    /**
     * PHP/Go/JS 等非 Java 制品没有 .java/.class 时，streaming 计数全为 0。
     * 这不是解析失败：不得覆盖已有图，也不得中断后续语言引擎自建调用图。
     */
    static boolean skipEmptyJavaCallGraphWrite(CallGraphParseStats stats,
                                               Long projectId,
                                               String graphBuildId,
                                               String projectLanguage) {
        if (stats == null || stats.getTotalFiles() > 0 || stats.getFailedFiles() > 0) {
            return false;
        }
        log.info("[CallGraph] 制品无可解析 .java/.class，跳过 Java 调用图写入（保留现有调用图）"
                        + " projectId={} language={} graphBuildId={} {}",
                projectId, projectLanguage, graphBuildId, stats.toLogLine());
        return true;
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
