package com.codeaudit.code_audit_backend.scan;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.audit.ScanCompletedDualPublisher;
import com.codeaudit.code_audit_backend.scan.AnalysisRunPort;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.SastSinkDedupGate;
import com.codeaudit.code_audit_backend.analysis.StaticAnalysisEngine;
import com.codeaudit.code_audit_backend.analysis.StaticAnalysisEngineRegistry;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerProperties;
import com.codeaudit.code_audit_backend.audit.DefaultEngineFindingFactory;
import com.codeaudit.code_audit_backend.audit.SastCallChainQueryService;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taint.PrivateMethodReachabilityProver;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.component.ComponentPersistenceService;
import com.codeaudit.code_audit_backend.component.ComponentScanEngine;
import com.codeaudit.code_audit_backend.component.ComponentScanResult;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.finding.FindingMergeResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeCompleteness;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingRegistryProperties;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlanner;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanResultMerger;
import com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import org.neo4j.driver.exceptions.ServiceUnavailableException;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeVersionService;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * 统一扫描流水线：PREPARE → PARSE_CALLGRAPH? → SAST_SCAN|AI_AUDIT → COMPONENT_SCAN? → PERSIST。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ScanPipelineWorker {

    private final ProjectService projectService;
    private final SastRuleNeo4jEngine sastRuleNeo4jEngine;
    private final StaticAnalysisEngineRegistry staticAnalysisEngineRegistry;
    private final AnalysisRunPort analysisRunPort;
    private final ScanCompletedDualPublisher scanCompletedDualPublisher;
    private final com.codeaudit.code_audit_backend.audit.ai.codestore.CodeStoreImportTrigger codeStoreImportTrigger;
    private final CallGraphParseService callGraphParseService;
    private final FileInfoService fileInfoService;
    private final LicenseGuard licenseGuard;
    private final ComponentScanEngine componentScanEngine;
    private final ComponentPersistenceService componentPersistenceService;
    private final ProjectConfigRepository projectConfigRepository;
    private final CallGraphCacheService callGraphCacheService;
    private final FindingRegistryProperties findingRegistryProperties;
    private final FindingMergeService findingMergeService;
    private final IncrementalScanPlanner incrementalScanPlanner;
    private final IncrementalScanResultMerger incrementalScanResultMerger;
    private final ProjectScanModeService projectScanModeService;
    private final VulnOpsFindingSyncService vulnOpsFindingSyncService;
    private final ArtifactSimpleDetectorScanService artifactSimpleDetectorScanService;
    private final ArtifactFindingCallGraphResolver artifactFindingCallGraphResolver;
    private final TaintTrackingCoordinator taintTrackingCoordinator;
    /** M4/TODO-099：卫生规则组（配置/密码学/传输类第二检测面，全引擎执行）。 */
    private final HygieneRuleScanService hygieneRuleScanService;
    /** M5/TODO-100：项目全局状态上下文采集（安装锁/调试开关/lockfile 完整性），供 AI 复核注入。 */
    private final ProjectGlobalContextService projectGlobalContextService;
    private final com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService entryInventoryService;
    private final VulnerabilityService vulnerabilityService;
    private final UploadArtifactIntegrityService uploadArtifactIntegrityService;
    private final ScanResourceGovernor scanResourceGovernor;
    private final ScanStageExecutorService scanStageExecutorService;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;
    private final JavaDeepWorkerProperties javaDeepWorkerProperties;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;
    private final ScanScopeVersionService scanScopeVersionService;
    private final VulnerabilityRepository vulnerabilityRepository;
    /** 重扫清零续扫游标：制品/覆盖扫描下旧游标会让前 N 个 Sink 永不再分析（漏检）。 */
    private final com.codeaudit.code_audit_backend.audit.TaintResumeStore taintResumeStore;
    /** 重扫结果快照：删除前备份，失败恢复，成功清理（修"一次失败重扫=历史结果丢失"）。 */
    private final ScanResultSnapshotService scanResultSnapshotService;
    private final ProjectComponentRepository projectComponentRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    private final com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService aiConclusionBackupService;
    private final FindingFingerprintService findingFingerprintService;

    /** 附加 SQL 注入结果在污点引擎中的合成 ruleId（与内置 SAST 规则 ID 空间隔离）。 */
    private static final Long ARTIFACT_SQL_TAINT_RULE_ID = -1001L;

    /** 附加检测器发现的规则码（不落 SastRule 表，仅用于证据行 rule_code 与检索）。 */
    private static final String ARTIFACT_SQL_TAINT_RULE_CODE = "ARTIFACT-SQL-TAINT";

    @Value("${scan.component.stage-timeout-seconds:300}")
    private int componentScanStageTimeoutSeconds;

    @Value("${scan.artifact-detector.stage-timeout-seconds:180}")
    private int artifactDetectorStageTimeoutSeconds;

    /** 检测器通道多调用链污点追踪开关：开启后 mapperCallerGraph.chains 的备选链逐条喂引擎，
     *  统一聚合到主链 vulnKey（strongest-wins）；默认关闭，灰度按项目开启。 */
    @Value("${scan.artifact-taint.multi-chain.enabled:false}")
    private boolean artifactTaintMultiChainEnabled;

    /** 同项目扫描冲突时等待前一个扫描释放图锁的最长时间；
     *  快速失败的重试退避只有秒级，而一次扫描长达分钟级，失败即浪费一次重试。 */
    @Value("${scan.graph-mutation-wait-seconds:600}")
    private long graphMutationWaitSeconds;

    /** TODO-249：同任务重复链路的无损折叠闸门（检测器通道跨通道折叠）；未装配时等价于 off。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private SastSinkDedupGate sinkDedupGate;

    public ScanPipelineResult run(ScanExecutionContext ctx) throws Exception {
        try (ProjectGraphMutationGuard.Lease ignored =
                     projectGraphMutationGuard.acquireProject(
                             ctx.getProjectId(), graphMutationWaitSeconds * 1000L)) {
            ScanPipelineResult result = runLocked(ctx);
            // 成功收尾：快照使命完成（与 AI 结论备份的 cleanup 对称）
            scanResultSnapshotService.cleanupProject(ctx.getProjectId());
            return result;
        } catch (Exception e) {
            // 失败/超时中断/取消：恢复删除前的历史结果（无快照时 no-op，幂等可重试）
            scanResultSnapshotService.restoreProject(ctx.getProjectId());
            throw e;
        }
    }

    private ScanPipelineResult runLocked(ScanExecutionContext ctx) throws Exception {
        licenseGuard.requireValid();
        ScanProgressReporter reporter = ctx.getProgressReporter();
        Neo4jCancellationGuard.bind(new Neo4jCancellationGuard.Probe() {
            @Override
            public boolean isCancelled() {
                try {
                    reporter.checkCancelled();
                    return false;
                } catch (ScanCancelledException cancelled) {
                    return true;
                }
            }
        });
        try {
            return runLockedBound(ctx, reporter);
        } finally {
            Neo4jCancellationGuard.unbind();
        }
    }

    private ScanPipelineResult runLockedBound(ScanExecutionContext ctx, ScanProgressReporter reporter) throws Exception {
        reporter.update(2, ScanStage.PREPARE, "校验项目配置...");
        reporter.checkCancelled();

        String artifactFilename = resolveArtifactFilename(ctx);
        Path artifactPath = resolveTaskArtifactPath(ctx, artifactFilename);
        if (artifactPath == null) {
            throw new IllegalStateException("上传制品不存在或已被删除: " + artifactFilename);
        }

        assertTaskArtifactIntegrity(ctx, artifactPath, artifactFilename);
        resetTaskSnapshots(ctx);

        ScanOptions scanOptions = ctx.getScanOptions();
        if (scanScopeVersionService != null) {
            scanScopeVersionService.capture(ctx.getEngine(), ctx.getLanguage(), scanOptions);
        }
        IncrementalScanPlan incrementalPlan = incrementalScanPlanner.plan(
                ctx.getProjectId(), ctx.getTaskId(), artifactPath, scanOptions, ctx.getTriggerSource());
        if (ctx.isAiMemEngine() && incrementalPlan != null && !incrementalPlan.isFullScan()) {
            log.info("[ScanPipeline] AI_MEM 忽略增量/复用 mode={} reason={}，改为全量审计 projectId={} taskId={}",
                    incrementalPlan.getMode(), incrementalPlan.getReason(),
                    ctx.getProjectId(), ctx.getTaskId());
            incrementalPlan = IncrementalScanPlan.fullScan("AI 技能引擎每次重新执行审计");
        }
        // 运行时语义可能在任务入队后变化，不能继续信任创建任务时的快照。
        ScanScopeSnapshot scanScopeSnapshot = ScanScopeSnapshot.from(
                ctx.getEngine(),
                scanOptions,
                callGraphRuntimeConfig.resolvedUnpackMaxDepth());
        ScanExecutionContext executionCtx = ctx.toBuilder()
                .incrementalScanPlan(incrementalPlan)
                .scanScopeSnapshot(scanScopeSnapshot)
                .build();
        log.info("[ScanPipeline] 增量规划 projectId={} taskId={} mode={} reason={} changedFiles={}",
                executionCtx.getProjectId(), executionCtx.getTaskId(), incrementalPlan.getMode(),
                incrementalPlan.getReason(), incrementalPlan.safeChangedFiles().size());

        if (shouldForceCallGraphRebuild(executionCtx.isOverwrite())) {
            reporter.update(3, ScanStage.PREPARE, "覆盖扫描清理旧漏洞快照、组件快照与图数据...");
            // TODO-089：清空前按指纹快照 AI 结论，新一轮同指纹落库时回填（全量重审不丢已审判定）
            aiConclusionBackupService.backupProject(executionCtx.getProjectId());
            // 删除前备份全量结果行：分析中途失败时由 run 包装层恢复（幂等，复用未消费快照）
            scanResultSnapshotService.backupProject(executionCtx.getProjectId());
            // 引擎隔离删除：polyglot fan-out 下后完成的引擎不得清掉先完成引擎的漏洞行
            sastRuleNeo4jEngine.deleteVulnerabilitiesByProjectIdAndEngine(
                    executionCtx.getProjectId(), executionCtx.getEngine());
            componentPersistenceService.deleteByProjectId(executionCtx.getProjectId());
            sastRuleNeo4jEngine.prepareProjectRescan(executionCtx.getProjectId());
            callGraphCacheService.invalidateCallGraph(executionCtx.getProjectId());
            // 重扫清零续扫游标：全量重扫必须从第 0 个 Sink 开始，旧游标会让前 N 个 Sink 永不再分析
            taintResumeStore.clearForProject(executionCtx.getProjectId().intValue());
            incrementalPlan = IncrementalScanPlan.fullScan("overwrite=true 强制全量");
        } else if (incrementalPlan.isFullScan()) {
            reporter.update(5, ScanStage.PREPARE, "全量扫描清理旧漏洞与组件快照，保留可复用调用图...");
            aiConclusionBackupService.backupProject(executionCtx.getProjectId());
            scanResultSnapshotService.backupProject(executionCtx.getProjectId());
            // 引擎隔离删除：同上——全量分支只清本引擎同族任务行，跨引擎行保留
            sastRuleNeo4jEngine.deleteVulnerabilitiesByProjectIdAndEngine(
                    executionCtx.getProjectId(), executionCtx.getEngine());
            componentPersistenceService.deleteByProjectId(executionCtx.getProjectId());
            taintResumeStore.clearForProject(executionCtx.getProjectId().intValue());
        }

        reporter.update(5, ScanStage.PREPARE, "准备完成");
        reporter.checkCancelled();

        Map<Long, List<Map<String, Object>>> result = new java.util.HashMap<Long, List<Map<String, Object>>>();
        AnalysisResult analysisResult = null;
        List<AnalysisWarning> pipelineWarnings = new ArrayList<AnalysisWarning>();
        boolean sastResultComplete = false;
        IncrementalScanResultMerger.MergeStats mergeStats = new IncrementalScanResultMerger.MergeStats(0, 0);

        if (incrementalPlan.isIdenticalReplay()) {
            reporter.update(80, resolveAnalysisStage(executionCtx), "制品与基线一致，复用扫描结果...");
            mergeStats = incrementalScanResultMerger.mergeBaselineResultsDetailed(
                    executionCtx.getProjectId(), executionCtx.getTaskId(), incrementalPlan);
            sastResultComplete = true;
        } else {
            boolean needCallGraph = shouldParseCallGraph(executionCtx);
            if (needCallGraph) {
                String contentSha256 = resolveContentSha256(executionCtx);
                if (incrementalPlan.isIncremental()) {
                    callGraphCacheService.invalidateCallGraph(executionCtx.getProjectId());
                    reporter.update(6, ScanStage.PARSE_CALLGRAPH, "增量更新调用图（变更文件）...");
                    CallGraphProgressListener listener = new CallGraphProgressListener() {
                        @Override
                        public void onProgress(double parsePhasePercent, String message) {
                            reporter.update(mapCallGraphProgress(parsePhasePercent), ScanStage.PARSE_CALLGRAPH, message);
                        }
                    };
                    CallGraphParseStats incrementalStats = null;
                    try (ScanResourceGovernor.ResourcePermit ignored = scanResourceGovernor.acquire(
                            ScanResourceGovernor.Stage.CALL_GRAPH, executionCtx.getProjectId(), executionCtx.getTaskId())) {
                        incrementalStats = callGraphParseService.parseCallGraphIncremental(
                                executionCtx.getProjectId(), artifactFilename, incrementalPlan, listener,
                                executionCtx.getScanOptions());
                    } catch (Exception incrementalGraphFailure) {
                        throwIfNeo4jUnavailable(incrementalGraphFailure);
                        pipelineWarnings.add(AnalysisWarning.builder()
                                .code("CALL_GRAPH_INCREMENTAL_FAILED")
                                .message("增量调用图失败，回退全量: " + incrementalGraphFailure.getMessage())
                                .stage(ScanStage.PARSE_CALLGRAPH.name())
                                .severity("ERROR")
                                .count(1)
                                .build());
                        incrementalPlan = IncrementalScanPlan.fullScan(
                                "增量调用图失败，回退全量: " + incrementalGraphFailure.getMessage());
                        executionCtx = executionCtx.toBuilder()
                                .incrementalScanPlan(incrementalPlan)
                                .build();
                        reporter.update(6, ScanStage.PARSE_CALLGRAPH, "增量调用图失败，回退全量重建...");
                        try (ScanResourceGovernor.ResourcePermit ignored = scanResourceGovernor.acquire(
                                ScanResourceGovernor.Stage.CALL_GRAPH, executionCtx.getProjectId(), executionCtx.getTaskId())) {
                            incrementalStats = callGraphParseService.parseCallGraph(
                                    executionCtx.getProjectId(), artifactFilename, listener,
                                    executionCtx.getScanOptions());
                        } catch (Exception fullGraphFailure) {
                            throwIfNeo4jUnavailable(fullGraphFailure);
                            throw fullGraphFailure;
                        }
                    }
                    reportCallGraphParseStats(executionCtx, incrementalStats, incrementalPlan.isFullScan() ? "全量" : "增量");
                    recordCallGraphIntegrity(executionCtx, incrementalStats, pipelineWarnings);
                    recordCallGraphBaseline(executionCtx, contentSha256, incrementalStats);
                    reporter.update(45, ScanStage.PARSE_CALLGRAPH, buildCallGraphCompleteMessage(incrementalStats));
                } else if (!shouldForceCallGraphRebuild(executionCtx.isOverwrite())
                        && callGraphCacheService.canReuseCallGraph(
                        executionCtx.getProjectId(), contentSha256, executionCtx.getScanOptions())) {
                    reporter.update(45, resolveAnalysisStage(executionCtx),
                            executionCtx.isAiMemEngine()
                                    ? "制品未变化，复用已有调用图，开始 AI 技能审计..."
                                    : "制品未变化，复用已有调用图，开始 SAST...");
                    log.info("[ScanPipeline] PARSE_CALLGRAPH 跳过重建 projectId={} taskId={} sha256={}",
                            executionCtx.getProjectId(), executionCtx.getTaskId(), contentSha256);
                } else {
                    callGraphCacheService.invalidateCallGraph(executionCtx.getProjectId());
                    reporter.update(6, ScanStage.PARSE_CALLGRAPH, "开始构建调用图...");
                    log.info("[ScanPipeline] PARSE_CALLGRAPH 开始 projectId={} taskId={} artifact={}",
                            executionCtx.getProjectId(), executionCtx.getTaskId(), artifactFilename);
                    CallGraphProgressListener listener = new CallGraphProgressListener() {
                        @Override
                        public void onProgress(double parsePhasePercent, String message) {
                            reporter.update(mapCallGraphProgress(parsePhasePercent), ScanStage.PARSE_CALLGRAPH, message);
                        }
                    };
                    CallGraphParseStats fullStats;
                    try (ScanResourceGovernor.ResourcePermit ignored = scanResourceGovernor.acquire(
                            ScanResourceGovernor.Stage.CALL_GRAPH, executionCtx.getProjectId(), executionCtx.getTaskId())) {
                        fullStats = callGraphParseService.parseCallGraph(
                                executionCtx.getProjectId(), artifactFilename, listener,
                                executionCtx.getScanOptions());
                    } catch (Exception graphFailure) {
                        throwIfNeo4jUnavailable(graphFailure);
                        throw graphFailure;
                    }
                    reportCallGraphParseStats(executionCtx, fullStats, "全量");
                    recordCallGraphIntegrity(executionCtx, fullStats, pipelineWarnings);
                    recordCallGraphBaseline(executionCtx, contentSha256, fullStats);
                    reporter.update(45, ScanStage.PARSE_CALLGRAPH, buildCallGraphCompleteMessage(fullStats));
                    log.info("[ScanPipeline] PARSE_CALLGRAPH 完成 projectId={} taskId={} {}",
                            executionCtx.getProjectId(), executionCtx.getTaskId(), fullStats.toLogLine());
                }
                reporter.checkCancelled();
            } else {
                log.info("[ScanPipeline] PARSE_CALLGRAPH 跳过 projectId={} taskId={} engine={} skipCallGraph={}",
                        executionCtx.getProjectId(), executionCtx.getTaskId(),
                        executionCtx.getEngine(), executionCtx.isSkipCallGraph());
            }

            ScanStage analysisStage = resolveAnalysisStage(executionCtx);
            reporter.update(resolveAnalysisStartPercent(executionCtx), analysisStage,
                    resolveAnalysisStartMessage(executionCtx));
            log.info("[ScanPipeline] {} 开始 projectId={} taskId={} engine={} incremental={}",
                    analysisStage.name(),
                    executionCtx.getProjectId(), executionCtx.getTaskId(),
                    executionCtx.getEngine(), incrementalPlan.isIncremental());
            StaticAnalysisEngine analysisEngine = staticAnalysisEngineRegistry.resolve(executionCtx.getEngine());
            AnalysisRequest analysisRequest = AnalysisRequest.fromScanContext(executionCtx, incrementalPlan);
            if (analysisEngine.capabilities().isRequiresSastPermit()) {
                try (ScanResourceGovernor.ResourcePermit ignored = scanResourceGovernor.acquire(
                        ScanResourceGovernor.Stage.SAST, executionCtx.getProjectId(), executionCtx.getTaskId())) {
                    analysisResult = executeAnalysisEngine(analysisEngine, analysisRequest);
                }
            } else {
                analysisResult = executeAnalysisEngine(analysisEngine, analysisRequest);
            }
            result = analysisResult.getLegacyRuleResults();
            if (analysisEngine.capabilities().isLegacyNeo4jTaint()) {
                ArtifactDetectorStageResult detectorResult = persistArtifactDetectorFindings(
                        executionCtx, artifactPath, incrementalPlan, analysisResult.getAnalysisRunId(),
                        analysisResult.getSinkRetainedIndex());
                pipelineWarnings.addAll(detectorResult.warnings);
                mergeArtifactDetectorMetrics(analysisResult, detectorResult);
                ArtifactDetectorCoverageMerge.Decision coverage = ArtifactDetectorCoverageMerge.merge(
                        analysisResult.getCompleteness(),
                        executionCtx.getEngine(),
                        executionCtx.getLanguage(),
                        detectorResult.candidateCount,
                        hasBlockingPipelineWarning(pipelineWarnings));
                coverage.applyTo(analysisResult);
                if (!coverage.isSastCompleteForMerge()) {
                    for (AnalysisWarning warning : coverage.getWarnings()) {
                        if (ArtifactDetectorCoverageMerge.NOT_MAIN_ENGINE_TAINT.equals(warning.getCode())) {
                            pipelineWarnings.add(warning);
                        }
                    }
                }
                Map<String, Object> stageMetrics = analysisResult.getMetrics().getStageMetrics();
                if (stageMetrics != null) {
                    stageMetrics.put("artifactDetectorCoverage", "LIGHTWEIGHT_TEXT");
                    stageMetrics.put("mainEngineTaintCovered", Boolean.valueOf(
                            !ArtifactDetectorCoverageMerge.languageLacksMainEngineTaint(
                                    executionCtx.getEngine(), executionCtx.getLanguage())));
                }
                sastResultComplete = coverage.isSastCompleteForMerge()
                        && !hasBlockingPipelineWarning(pipelineWarnings);
            } else {
                sastResultComplete = analysisResult.getCompleteness() != AnalysisCompleteness.PARTIAL
                        && analysisResult.getCompleteness() != AnalysisCompleteness.FAILED
                        && pipelineWarnings.isEmpty();
            }
            if (incrementalPlan.isIncremental()) {
                reporter.update(80, analysisStage, "合并增量基线结果...");
                long mergeStart = System.currentTimeMillis();
                mergeStats = incrementalScanResultMerger.mergeBaselineResultsDetailed(
                        executionCtx.getProjectId(), executionCtx.getTaskId(), incrementalPlan);
                log.info("[ScanPipeline] 增量基线合并完成 projectId={} taskId={} elapsedMs={}",
                        executionCtx.getProjectId(), executionCtx.getTaskId(),
                        System.currentTimeMillis() - mergeStart);
            }
            log.info("[ScanPipeline] {} 完成 projectId={} taskId={} ruleGroups={} candidateVulns={}",
                    analysisStage.name(),
                    executionCtx.getProjectId(), executionCtx.getTaskId(),
                    result != null ? result.size() : 0,
                    countCandidateVulns(result));
            reporter.checkCancelled();
        }

        ComponentScanResult componentScanResult = null;
        if (isComponentScanEnabled(executionCtx) && !incrementalPlan.shouldSkipComponentScan()) {
            try {
                componentScanResult = runComponentScanWithTimeout(executionCtx, artifactPath);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw interrupted;
            } catch (Exception componentEx) {
                log.warn("Component scan failed taskId={} projectId={}: {}",
                        executionCtx.getTaskId(), executionCtx.getProjectId(), componentEx.getMessage());
                componentScanResult = ComponentScanResult.failed(componentEx.getMessage());
            }
            reporter.checkCancelled();
        } else {
            log.info("[ScanPipeline] COMPONENT_SCAN 跳过 projectId={} taskId={} reason={}",
                    executionCtx.getProjectId(), executionCtx.getTaskId(), incrementalPlan.getReason());
        }

        if (shouldClearTaskComponentSnapshots(executionCtx, incrementalPlan, componentScanResult)) {
            componentPersistenceService.deleteByAuditTaskId(executionCtx.getTaskId());
            log.info("[ScanPipeline] 已清除本任务组件快照 projectId={} taskId={}",
                    executionCtx.getProjectId(), executionCtx.getTaskId());
        }

        // M4/TODO-099：卫生规则组（配置/密码学/传输第二检测面）。任何异常不阻塞主管线；
        // findings 直接落 vulnerabilities，由 FindingMergeService 收尾并入台账（与附加检测器同模式）。
        try {
            HygieneRuleScanService.HygieneScanResult hygieneResult =
                    hygieneRuleScanService.scan(artifactPath, executionCtx.getProjectId());
            if (!hygieneResult.findings.isEmpty()) {
                String hygieneArtifactName = artifactPath != null && artifactPath.getFileName() != null
                        ? artifactPath.getFileName().toString() : "";
                int hygienePersisted = 0;
                for (VulnerabilityDTO dto : hygieneResult.findings) {
                    decorateArtifactFinding(executionCtx, dto, hygieneArtifactName);
                    vulnerabilityService.addVulnerabilityReturnId(dto, executionCtx.getTaskId());
                    hygienePersisted++;
                }
                log.info("[ScanPipeline] 卫生规则完成 projectId={} taskId={} files={} findings={} persisted={} hits={}",
                        executionCtx.getProjectId(), executionCtx.getTaskId(), hygieneResult.scannedFiles,
                        hygieneResult.findings.size(), hygienePersisted, hygieneResult.ruleHits);
            } else {
                log.info("[ScanPipeline] 卫生规则完成（无命中）projectId={} taskId={} files={}",
                        executionCtx.getProjectId(), executionCtx.getTaskId(), hygieneResult.scannedFiles);
            }
        } catch (Exception hygieneEx) {
            log.warn("[ScanPipeline] 卫生规则阶段失败（不阻塞管线）projectId={} taskId={} reason={}",
                    executionCtx.getProjectId(), executionCtx.getTaskId(), hygieneEx.getMessage());
        }

        // M5/TODO-100：全局状态上下文采集（安装锁/调试开关/lockfile），覆盖写 project_scan_context
        try {
            Map<String, Object> globalContext = projectGlobalContextService.collectAndPersist(
                    executionCtx.getProjectId(), executionCtx.getTaskId(), artifactPath);
            log.info("[ScanPipeline] 全局上下文采集完成 projectId={} taskId={} facts={}",
                    executionCtx.getProjectId(), executionCtx.getTaskId(),
                    globalContext != null ? globalContext.keySet() : java.util.Collections.emptySet());
        } catch (Exception contextEx) {
            log.warn("[ScanPipeline] 全局上下文采集失败（不阻塞管线）projectId={} reason={}",
                    executionCtx.getProjectId(), contextEx.getMessage());
        }

        // TODO-191 PR-A：项目级入口清单采集（入口巡检轨道的审计单元面），覆盖写 entry_inventory
        try {
            int entryCount = entryInventoryService.collectAndPersist(
                    executionCtx.getProjectId(), executionCtx.getTaskId(), artifactPath,
                    analysisResult != null ? analysisResult.getCallGraph() : null,
                    executionCtx.getLanguage(), executionCtx.getArtifactSha256(),
                    analysisResult != null ? analysisResult.getBusinessRelationFacts() : null);
            log.info("[ScanPipeline] 入口清单采集完成 projectId={} taskId={} entries={}",
                    executionCtx.getProjectId(), executionCtx.getTaskId(), entryCount);
        } catch (Exception inventoryEx) {
            log.warn("[ScanPipeline] 入口清单采集失败（不阻塞管线）projectId={} reason={}",
                    executionCtx.getProjectId(), inventoryEx.getMessage());
        }

        reporter.update(94, ScanStage.PERSIST, "汇总扫描结果...");
        projectService.updateProjectAuditCompleted(executionCtx.getProjectId(), true);

        FindingMergeResult mergeResult = null;
        if (findingRegistryProperties.isRegistryEnabled() && findingRegistryProperties.isMergeOnPersist()) {
            reporter.update(96, ScanStage.PERSIST, "合并漏洞台账...");
            boolean scaResultComplete = isScaResultComplete(
                    executionCtx, incrementalPlan, componentScanResult);
            // 范围指纹传运行时实际生效的：缺席推断只在它与上一个可比任务一致时进行（TODO-235）
            mergeResult = findingMergeService.mergeTask(
                    executionCtx.getProjectId(),
                    executionCtx.getTaskId(),
                    new FindingMergeCompleteness(sastResultComplete, scaResultComplete),
                    scanScopeSnapshot != null ? scanScopeSnapshot.getFingerprint() : null);
            reporter.update(98, ScanStage.PERSIST, "漏洞台账合并完成...");
            vulnOpsFindingSyncService.syncProjectIfEnabled(executionCtx.getProjectId(), executionCtx.getTaskId());
        }

        ScanResultSnapshot resultSnapshot = buildResultSnapshot(
                executionCtx, incrementalPlan, componentScanResult, result, mergeStats.removedCount);
        // TODO-089：扫描成功收尾，AI 结论快照使命完成（失败路径留给下一轮覆盖重备）
        aiConclusionBackupService.cleanupProject(executionCtx.getProjectId());
        if (analysisResult != null) {
            if (!pipelineWarnings.isEmpty()) {
                mergePipelineWarnings(analysisResult, pipelineWarnings);
            }
            analysisRunPort.complete(analysisResult);
        }
        ScanPipelineResult pipelineResult = ScanPipelineResult.fromCombined(
                executionCtx,
                result,
                componentScanResult,
                mergeResult,
                incrementalPlan,
                resultSnapshot,
                analysisResult,
                analysisResult == null ? pipelineWarnings : Collections.<AnalysisWarning>emptyList());
        projectScanModeService.onScanSucceeded(executionCtx.getProjectId());
        reporter.update(100, ScanStage.COMPLETED, "扫描完成");
        // M1 事件链生产侧：成功终态双写 evt.scan.completed（旁路，默认关）
        scanCompletedDualPublisher.publishIfEnabled(
                executionCtx.getTaskId(),
                executionCtx.getProjectId(),
                "COMPLETED",
                pipelineResult.getTotalVulnerabilities());
        // 补码内容库:扫描终态旁路导入(§5.1 触发①;单线程后台,失败不影响扫描)
        codeStoreImportTrigger.triggerImport(executionCtx.getProjectId());
        log.info("Scan pipeline completed taskId={} projectId={} ruleGroups={} vulns={} components={} componentVulns={}",
                executionCtx.getTaskId(), executionCtx.getProjectId(), pipelineResult.getRuleGroupCount(),
                pipelineResult.getTotalVulnerabilities(),
                componentScanResult != null ? componentScanResult.getTotalComponents() : 0,
                componentScanResult != null ? componentScanResult.getTotalComponentVulns() : 0);
        return pipelineResult;
    }

    static boolean isReusableCallGraphBaseline(CallGraphParseStats stats) {
        return stats != null && stats.isComplete();
    }

    static boolean shouldForceCallGraphRebuild(boolean overwrite) {
        return overwrite;
    }

    static void throwIfNeo4jUnavailable(Throwable error) {
        if (!isNeo4jUnavailable(error)) {
            return;
        }
        throw new IllegalStateException("图数据库未连接（bolt://127.0.0.1:7687），请启动 Neo4j", error);
    }

    static boolean isNeo4jUnavailable(Throwable error) {
        Throwable cursor = error;
        while (cursor != null) {
            if (cursor instanceof ServiceUnavailableException) {
                return true;
            }
            String message = cursor.getMessage();
            if (message != null && (message.contains("7687") || message.contains("Unable to connect"))) {
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    private ScanResultSnapshot buildResultSnapshot(ScanExecutionContext ctx,
                                                   IncrementalScanPlan incrementalPlan,
                                                   ComponentScanResult componentScanResult,
                                                   Map<Long, List<Map<String, Object>>> result,
                                                   int removedCount) {
        int engineRuleGroupCount = result != null ? result.size() : 0;
        int engineFindingCount = countCandidateVulns(result);
        long storedSastCount = ctx != null && ctx.getTaskId() != null
                ? vulnerabilityRepository.countByAuditTaskId(ctx.getTaskId())
                : 0L;
        long storedComponentCount = ctx != null && ctx.getTaskId() != null
                ? projectComponentRepository.countByAuditTaskId(ctx.getTaskId())
                : 0L;
        long storedComponentVulnerabilityCount = ctx != null && ctx.getTaskId() != null
                ? componentVulnerabilityRepository.countByAuditTaskId(ctx.getTaskId())
                : 0L;
        return ScanResultSnapshot.from(
                ctx,
                incrementalPlan,
                componentScanResult,
                engineRuleGroupCount,
                engineFindingCount,
                storedSastCount,
                storedComponentCount,
                storedComponentVulnerabilityCount,
                removedCount);
    }

    private void resetTaskSnapshots(ScanExecutionContext ctx) {
        if (ctx == null || ctx.getTaskId() == null) {
            return;
        }
        vulnerabilityService.deleteByAuditTaskId(ctx.getTaskId());
        componentPersistenceService.deleteByAuditTaskId(ctx.getTaskId());
        log.info("[ScanPipeline] 已重置任务结果快照 projectId={} taskId={} engine={}",
                ctx.getProjectId(), ctx.getTaskId(), ctx.getEngine());
    }

    private AnalysisResult executeAnalysisEngine(StaticAnalysisEngine engine,
                                                 AnalysisRequest request) throws IOException {
        com.codeaudit.code_audit_backend.analysis.AnalysisHandle handle = engine.submit(request);
        return engine.collect(handle.getAnalysisRunId());
    }

    private boolean shouldClearTaskComponentSnapshots(ScanExecutionContext ctx,
                                                      IncrementalScanPlan incrementalPlan,
                                                      ComponentScanResult componentScanResult) {
        if (!isComponentScanEnabled(ctx)) {
            return true;
        }
        if (incrementalPlan != null && incrementalPlan.shouldSkipComponentScan()) {
            return false;
        }
        if (componentScanResult == null) {
            return false;
        }
        return ComponentScanResult.STATUS_SKIPPED.equals(componentScanResult.getStatus())
                || ComponentScanResult.STATUS_FAILED.equals(componentScanResult.getStatus());
    }

    private boolean isScaResultComplete(ScanExecutionContext ctx,
                                        IncrementalScanPlan incrementalPlan,
                                        ComponentScanResult componentScanResult) {
        if (!isComponentScanEnabled(ctx)) {
            return false;
        }
        if (incrementalPlan != null && incrementalPlan.shouldSkipComponentScan()) {
            return true;
        }
        return componentScanResult != null
                && ComponentScanResult.STATUS_SUCCESS.equals(componentScanResult.getStatus());
    }

    private boolean isComponentScanEnabled(ScanExecutionContext ctx) {
        if (ctx == null) {
            return false;
        }
        ScanOptions scanOptions = ctx.getScanOptions();
        if (scanOptions != null && scanOptions.getScanComponentVulnerabilities() != null) {
            return Boolean.TRUE.equals(scanOptions.getScanComponentVulnerabilities());
        }
        Long projectId = ctx.getProjectId();
        if (projectId == null) {
            return false;
        }
        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        return projectConfig != null && Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities());
    }

    private ComponentScanResult runComponentScanWithTimeout(final ScanExecutionContext ctx,
                                                           final Path artifactPath) throws Exception {
        final int timeoutSeconds = normalizeComponentScanStageTimeoutSeconds();
        final Future<ComponentScanResult> future;
        try {
            future = scanStageExecutorService.submit(
                    ScanStageExecutorService.Stage.COMPONENT,
                    () -> {
                        try (ScanResourceGovernor.ResourcePermit ignored = scanResourceGovernor.acquire(
                                ScanResourceGovernor.Stage.COMPONENT, ctx.getProjectId(), ctx.getTaskId())) {
                            return componentScanEngine.scan(ctx, artifactPath);
                        } catch (ScanResourceBusyException busy) {
                            log.warn("Component scan resource busy taskId={} projectId={}: {}",
                                    ctx.getTaskId(), ctx.getProjectId(), busy.getMessage());
                            return ComponentScanResult.failed(
                                    "SCA 阶段资源繁忙，已跳过组件扫描以保留 SAST 结果");
                        }
                    });
        } catch (RejectedExecutionException rejected) {
            log.warn("Component scan coordinator saturated taskId={} projectId={}: {}",
                    ctx.getTaskId(), ctx.getProjectId(), rejected.getMessage());
            return ComponentScanResult.failed("SCA 阶段队列繁忙，已跳过组件扫描以保留 SAST 结果");
        }
        try {
            return future.get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException timeout) {
            scanStageExecutorService.cancel(
                    ScanStageExecutorService.Stage.COMPONENT, future, true);
            String message = "SCA 阶段超时（" + timeoutSeconds + "s），已跳过组件扫描以保留 SAST 结果";
            log.warn("Component scan timeout taskId={} projectId={} timeoutSeconds={}",
                    ctx.getTaskId(), ctx.getProjectId(), timeoutSeconds);
            return ComponentScanResult.failed(message);
        }
    }

    private int normalizeComponentScanStageTimeoutSeconds() {
        if (componentScanStageTimeoutSeconds < 30) {
            return 30;
        }
        return Math.min(componentScanStageTimeoutSeconds, 1800);
    }

    private ScanStage resolveAnalysisStage(ScanExecutionContext ctx) {
        return ctx != null && ctx.isAiMemEngine() ? ScanStage.AI_AUDIT : ScanStage.SAST_SCAN;
    }

    private String resolveAnalysisStartMessage(ScanExecutionContext ctx) {
        return ctx != null && ctx.isAiMemEngine() ? "开始 AI 技能审计..." : "开始 SAST 扫描...";
    }

    private int resolveAnalysisStartPercent(ScanExecutionContext ctx) {
        return ctx != null && ctx.isAiMemEngine() ? 10 : 46;
    }

    private boolean shouldParseCallGraph(ScanExecutionContext ctx) {
        if (ctx.isSkipCallGraph()) {
            return false;
        }
        if (LanguageCodes.isGo(ctx.getLanguage())
                || LanguageCodes.isPhp(ctx.getLanguage())
                || LanguageCodes.isJavaScript(ctx.getLanguage())
                || LanguageCodes.isPython(ctx.getLanguage())
                || LanguageCodes.isCpp(ctx.getLanguage())) {
            return false;
        }
        if (ctx.isCodeQlEngine() || ctx.isAiMemEngine() || ctx.isPhpSastEngine()) {
            return false;
        }
        if (ctx.isJavaDeepEngine()) {
            return !javaDeepWorkerProperties.remoteAvailable() || javaDeepWorkerProperties.isFallbackToCompat();
        }
        return ctx.isBuiltinEngine();
    }

    private String resolveArtifactFilename(ScanExecutionContext ctx) {
        if (ctx == null) {
            return null;
        }
        if (StringUtils.hasText(ctx.getArtifactFilename())) {
            return ctx.getArtifactFilename().trim().replace('\\', '/');
        }
        if (StringUtils.hasText(ctx.getArtifactPath())) {
            return Paths.get(ctx.getArtifactPath()).getFileName().toString();
        }
        if (StringUtils.hasText(ctx.getFileUuid())) {
            String fileUuid = ctx.getFileUuid().trim();
            if (fileUuid.contains(".") || fileUuid.contains("/")) {
                return fileUuid.replace('\\', '/');
            }
            return fileUuid + ".zip";
        }
        return null;
    }

    private Path resolveTaskArtifactPath(ScanExecutionContext ctx, String artifactFilename) {
        Path bound = TaskArtifactBinder.resolve(
                ctx != null ? ctx.getArtifactPath() : null,
                artifactFilename,
                new TaskArtifactBinder.FilenameResolver() {
                    @Override
                    public Path resolve(String filename) {
                        return callGraphParseService.resolveUploadedArtifactPath(filename);
                    }
                });
        if (bound == null && ctx != null && StringUtils.hasText(ctx.getArtifactPath())) {
            log.warn("[ScanPipeline] 任务制品快照路径不可用，禁止回退到项目当前文件 taskId={} path={}",
                    ctx.getTaskId(), ctx.getArtifactPath());
        }
        return bound;
    }

    private void assertTaskArtifactIntegrity(ScanExecutionContext ctx, Path artifactPath, String artifactFilename) {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            throw new IllegalStateException("制品不存在: " + artifactPath);
        }
        if (ctx != null && (StringUtils.hasText(ctx.getArtifactSha256()) || ctx.getArtifactSize() != null)) {
            FileInfo snapshot = new FileInfo();
            snapshot.setFileUuid(StringUtils.hasText(ctx.getFileUuid())
                    ? ctx.getFileUuid()
                    : uploadArtifactIntegrityService.fileUuidFromFilename(artifactFilename));
            snapshot.setFilePath(artifactPath.toString());
            snapshot.setContentSha256(ctx.getArtifactSha256());
            snapshot.setFileSize(ctx.getArtifactSize());
            uploadArtifactIntegrityService.assertIntact(artifactPath, snapshot);
            return;
        }
        callGraphParseService.assertArtifactIntegrity(
                artifactPath,
                artifactFilename,
                ctx != null ? ctx.getProjectId() : null);
    }

    private String resolveContentSha256(ScanExecutionContext ctx) {
        if (ctx != null && StringUtils.hasText(ctx.getArtifactSha256())) {
            return ctx.getArtifactSha256().trim().toLowerCase();
        }
        if (ctx != null && StringUtils.hasText(ctx.getFileUuid())) {
            Optional<FileInfo> byUuid = fileInfoService.getFileInfoByUuid(
                    uploadArtifactIntegrityService.fileUuidFromFilename(ctx.getFileUuid()));
            if (byUuid != null && byUuid.isPresent()
                    && StringUtils.hasText(byUuid.get().getContentSha256())) {
                return byUuid.get().getContentSha256().trim().toLowerCase();
            }
        }
        return null;
    }

    private static int countCandidateVulns(Map<Long, List<Map<String, Object>>> result) {
        if (result == null || result.isEmpty()) {
            return 0;
        }
        int total = 0;
        for (List<Map<String, Object>> group : result.values()) {
            if (group != null) {
                total += group.size();
            }
        }
        return total;
    }

    /** 解析 0–85% → 6–38%；写库 85–100% → 38–45% */
    static int mapCallGraphProgress(double parsePhasePercent) {
        if (parsePhasePercent <= 85.0) {
            return 6 + (int) Math.round(parsePhasePercent / 85.0 * 32.0);
        }
        double writePct = (parsePhasePercent - 85.0) / 15.0;
        return Math.min(45, 38 + (int) Math.round(writePct * 7.0));
    }

    private void reportCallGraphParseStats(ScanExecutionContext ctx,
                                         CallGraphParseStats stats,
                                         String modeLabel) {
        if (stats == null) {
            return;
        }
        log.info("[ScanPipeline] 调用图{}解析统计 projectId={} taskId={} {}",
                modeLabel, ctx.getProjectId(), ctx.getTaskId(), stats.toLogLine());
        if (stats.hasQualityWarning()) {
            log.warn("[ScanPipeline] 调用图质量告警 projectId={} taskId={} {}",
                    ctx.getProjectId(), ctx.getTaskId(), stats.toLogLine());
        }
    }

    private void recordCallGraphIntegrity(ScanExecutionContext ctx,
                                          CallGraphParseStats stats,
                                          List<AnalysisWarning> warnings) {
        if (stats != null && stats.isComplete()) {
            return;
        }
        if (stats != null && stats.getTotalFiles() <= 0 && stats.getFailedFiles() <= 0) {
            log.info("[ScanPipeline] 无可解析 Java 调用图文件，跳过完整性告警 projectId={} taskId={} {}",
                    ctx.getProjectId(), ctx.getTaskId(), stats.toLogLine());
            return;
        }
        Map<String, Object> details = new LinkedHashMap<String, Object>();
        if (stats != null) {
            details.put("strategy", stats.getStrategy());
            details.put("algorithm", stats.getAlgorithm());
            details.put("totalFiles", stats.getTotalFiles());
            details.put("successFiles", stats.getSuccessFiles());
            details.put("failedFiles", stats.getFailedFiles());
            details.put("sampleFailedEntries", sampleEntries(stats.getFailedEntries(), 20));
        }
        warnings.add(AnalysisWarning.builder()
                .code("CALL_GRAPH_INCOMPLETE")
                .message(stats == null
                        ? "调用图解析未返回统计，本次结果不可作为复用基线"
                        : "调用图存在 " + stats.getFailedFiles() + " 个失败文件，本次结果不可作为复用基线")
                .stage(ScanStage.PARSE_CALLGRAPH.name())
                .severity("ERROR")
                .count(stats != null ? Math.max(1, stats.getFailedFiles()) : 1)
                .details(details)
                .build());
    }

    private void recordCallGraphBaseline(ScanExecutionContext ctx,
                                         String contentSha256,
                                         CallGraphParseStats stats) {
        boolean reusable = isReusableCallGraphBaseline(stats);
        boolean recorded = callGraphCacheService.markCallGraphBuiltIfComplete(
                ctx.getProjectId(), contentSha256, stats, ctx.getScanOptions());
        if (reusable && recorded) {
            log.info("[ScanPipeline] 调用图已进入复用基线 projectId={} taskId={}",
                    ctx.getProjectId(), ctx.getTaskId());
            return;
        }
        if (!reusable) {
            log.warn("[ScanPipeline] 调用图结果不完整，调用图不进入复用基线 projectId={} taskId={}",
                    ctx.getProjectId(), ctx.getTaskId());
        } else {
            log.error("[ScanPipeline] 调用图完整但复用基线保存失败 projectId={} taskId={}",
                    ctx.getProjectId(), ctx.getTaskId());
        }
    }

    private void mergePipelineWarnings(AnalysisResult analysisResult,
                                       List<AnalysisWarning> pipelineWarnings) {
        List<AnalysisWarning> merged = new ArrayList<AnalysisWarning>();
        if (analysisResult.getWarnings() != null) {
            merged.addAll(analysisResult.getWarnings());
        }
        merged.addAll(pipelineWarnings);
        analysisResult.setWarnings(merged);
        if (analysisResult.getCompleteness() != AnalysisCompleteness.FAILED) {
            analysisResult.setCompleteness(AnalysisCompleteness.PARTIAL);
        }
        if (!StringUtils.hasText(analysisResult.getDegradedReason()) && !pipelineWarnings.isEmpty()) {
            analysisResult.setDegradedReason(pipelineWarnings.get(0).getMessage());
        }
        if (analysisResult.getMetrics() == null) {
            analysisResult.setMetrics(com.codeaudit.code_audit_backend.analysis.AnalysisMetrics.builder().build());
        }
        for (AnalysisWarning warning : pipelineWarnings) {
            if (warning == null) {
                continue;
            }
            int count = warning.getCount() != null ? Math.max(1, warning.getCount()) : 1;
            if ("CALL_GRAPH_INCOMPLETE".equals(warning.getCode())) {
                analysisResult.getMetrics().setFailedFileCount(
                        analysisResult.getMetrics().getFailedFileCount() + count);
            } else if ("ARTIFACT_DETECTOR_TIMEOUT".equals(warning.getCode())) {
                analysisResult.getMetrics().setTimedOutStageCount(
                        analysisResult.getMetrics().getTimedOutStageCount() + 1);
            } else if ("ARTIFACT_DETECTOR_OOM".equals(warning.getCode())
                    || "ARTIFACT_DETECTOR_MEMORY_PRESSURE".equals(warning.getCode())) {
                analysisResult.getMetrics().setTimedOutStageCount(
                        analysisResult.getMetrics().getTimedOutStageCount() + 1);
            } else if ("ARTIFACT_FINDING_PERSIST_FAILED".equals(warning.getCode())) {
                analysisResult.getMetrics().setPersistenceFailureCount(
                        analysisResult.getMetrics().getPersistenceFailureCount() + count);
            }
        }
    }

    static boolean hasBlockingPipelineWarning(List<AnalysisWarning> warnings) {
        if (warnings == null || warnings.isEmpty()) {
            return false;
        }
        for (AnalysisWarning warning : warnings) {
            if (warning == null) {
                continue;
            }
            if (ArtifactDetectorCoverageMerge.LIGHTWEIGHT.equals(warning.getCode())) {
                continue;
            }
            String severity = warning.getSeverity();
            if ("INFO".equalsIgnoreCase(severity)) {
                continue;
            }
            return true;
        }
        return false;
    }

    private void mergeArtifactDetectorMetrics(AnalysisResult analysisResult,
                                              ArtifactDetectorStageResult detectorResult) {
        if (analysisResult == null || detectorResult == null) {
            return;
        }
        if (analysisResult.getMetrics() == null) {
            analysisResult.setMetrics(com.codeaudit.code_audit_backend.analysis.AnalysisMetrics.builder().build());
        }
        analysisResult.getMetrics().setCandidateFindingCount(
                analysisResult.getMetrics().getCandidateFindingCount() + detectorResult.candidateCount);
        analysisResult.getMetrics().setPersistedFindingCount(
                analysisResult.getMetrics().getPersistedFindingCount() + detectorResult.persistedCount);
        Map<String, Object> stageMetrics = analysisResult.getMetrics().getStageMetrics() != null
                ? new LinkedHashMap<String, Object>(analysisResult.getMetrics().getStageMetrics())
                : new LinkedHashMap<String, Object>();
        stageMetrics.put("artifactDetectorCandidateFindingCount", detectorResult.candidateCount);
        stageMetrics.put("artifactDetectorPersistedFindingCount", detectorResult.persistedCount);
        stageMetrics.put("artifactDetector", detectorResult.scanMetrics);
        analysisResult.getMetrics().setStageMetrics(stageMetrics);
    }

    private static List<String> sampleEntries(List<String> entries, int limit) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyList();
        }
        return new ArrayList<String>(entries.subList(0, Math.min(Math.max(1, limit), entries.size())));
    }

    private static String buildCallGraphCompleteMessage(CallGraphParseStats stats) {
        if (stats == null) {
            return "调用图构建完成";
        }
        String base = "调用图构建完成：成功 " + stats.getSuccessFiles() + "/" + stats.getTotalFiles()
                + "，边 " + stats.getTotalEdges();
        if (stats.hasQualityWarning()) {
            return base + "（质量告警，详见日志）";
        }
        return base;
    }

    private ArtifactDetectorStageResult persistArtifactDetectorFindings(ScanExecutionContext ctx,
                                                                        Path artifactPath,
                                                                        IncrementalScanPlan incrementalPlan,
                                                                        String analysisRunId,
                                                                        SastSinkDedupGate.RetainedIndex cpgRetainedIndex)
            throws IOException {
        ScanProgressReporter reporter = ctx.getProgressReporter();
        if (reporter != null) {
            reporter.update(79, ScanStage.SAST_SCAN, "执行附加安全规则扫描...");
        }
        long detectorStart = System.currentTimeMillis();
        ArtifactDetectorBatchResult batch = runArtifactDetectorWithTimeout(ctx, artifactPath, incrementalPlan);
        List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>(batch.findings);
        List<AnalysisWarning> warnings = new ArrayList<AnalysisWarning>(batch.warnings);
        int count = Math.max(batch.count, findings.size());
        Map<String, Object> scanMetrics = batch.scanResult.toMetricsMap();
        long detectorElapsed = System.currentTimeMillis() - detectorStart;
        if (count <= 0) {
            if (reporter != null) {
                reporter.update(80, ScanStage.SAST_SCAN, "附加检测器（轻量文本）完成，非调用图污点");
            }
            log.info("[ScanPipeline] Artifact detector completed without findings projectId={} taskId={} elapsedMs={}",
                    ctx.getProjectId(), ctx.getTaskId(), detectorElapsed);
            return new ArtifactDetectorStageResult(0, 0, warnings, scanMetrics);
        }
        long persistStart = System.currentTimeMillis();
        String artifactFilename = artifactPath != null && artifactPath.getFileName() != null
                ? artifactPath.getFileName().toString()
                : "";
        for (VulnerabilityDTO dto : findings) {
            decorateArtifactFinding(ctx, dto, artifactFilename);
        }
        ArtifactTaintTrackingOutcome taintOutcome = applyArtifactTaintTracking(ctx, findings);
        if (taintOutcome.warning != null) {
            warnings.add(taintOutcome.warning);
        }
        ArtifactPersistOutcome outcome = persistArtifactFindings(
                ctx, analysisRunId, findings, taintOutcome, cpgRetainedIndex);
        int persistedCount = outcome.persistedCount;
        int persistenceFailureCount = outcome.persistenceFailureCount;
        int evidencePersistedCount = outcome.evidencePersistedCount;
        int evidenceFailureCount = outcome.evidenceFailureCount;
        if (evidenceFailureCount > 0) {
            warnings.add(AnalysisWarning.builder()
                    .code("ARTIFACT_EVIDENCE_PERSIST_FAILED")
                    .message("附加检测器有 " + evidenceFailureCount + " 条污点证据落库失败")
                    .stage(ScanStage.PERSIST.name())
                    .severity("WARN")
                    .count(evidenceFailureCount)
                    .build());
        }
        if (persistenceFailureCount > 0) {
            warnings.add(AnalysisWarning.builder()
                    .code("ARTIFACT_FINDING_PERSIST_FAILED")
                    .message("附加检测器有 " + persistenceFailureCount + " 条结果落库失败")
                    .stage(ScanStage.PERSIST.name())
                    .severity("ERROR")
                    .count(persistenceFailureCount)
                    .build());
        }
        if (reporter != null) {
            reporter.update(80, ScanStage.SAST_SCAN, "附加安全规则扫描完成");
        }
        log.info("[ScanPipeline] Artifact detector findings persisted projectId={} taskId={} candidates={} persisted={} failed={} evidence={} evidenceFailed={} sinkDedupMode={} sinkDedupFolded={} scanElapsedMs={} persistElapsedMs={}",
                ctx.getProjectId(), ctx.getTaskId(), count, persistedCount, persistenceFailureCount,
                evidencePersistedCount, evidenceFailureCount,
                outcome.sinkDedupMode, outcome.sinkDedupFolded,
                detectorElapsed, System.currentTimeMillis() - persistStart);
        return new ArtifactDetectorStageResult(count, persistedCount, warnings, scanMetrics);
    }

    /** {@link #persistArtifactFindings} 的计数产物。 */
    static final class ArtifactPersistOutcome {
        int persistedCount;
        int persistenceFailureCount;
        int evidencePersistedCount;
        int evidenceFailureCount;
        SastSinkDedupGate.Mode sinkDedupMode = SastSinkDedupGate.Mode.OFF;
        int sinkDedupFolded;
    }

    /**
     * 检测器行的折叠选择与落库（从 {@link #persistArtifactDetectorFindings} 拆出，包内可见便于单测直接驱动）。
     * TODO-249：预评估 → 折叠选择 → 落库。证据 finding 先构建（纯计算），折叠判定用它的证据层判定；
     * 构建失败的行照旧落漏洞行，证据失败照旧在落库阶段按原口径计数。
     */
    ArtifactPersistOutcome persistArtifactFindings(ScanExecutionContext ctx,
                                                   String analysisRunId,
                                                   List<VulnerabilityDTO> findings,
                                                   ArtifactTaintTrackingOutcome taintOutcome,
                                                   SastSinkDedupGate.RetainedIndex cpgRetainedIndex) {
        ArtifactPersistOutcome outcome = new ArtifactPersistOutcome();
        List<ArtifactCandidate> candidates = evaluateArtifactCandidates(
                ctx, analysisRunId, findings, taintOutcome);
        SastSinkDedupGate.ChannelPlan<ArtifactCandidate> dedupPlan =
                planArtifactSinkDedup(candidates, cpgRetainedIndex);
        outcome.sinkDedupMode = dedupPlan.mode();
        // 被折叠的行只有在其保留行确实落库成功后才丢弃；保留行落库失败时它们回退为各自落库
        SastSinkDedupGate.persistAll(dedupPlan, candidates, candidate -> {
            VulnerabilityDTO dto = candidate.dto;
            applyArtifactSeverityFloor(dedupPlan, candidate);
            boolean vulnerabilityRowLanded = false;
            try {
                // TODO-089：制品检测器通道统一位置指纹（v3）——消除该通道 finding_fingerprint NULL
                if (!org.springframework.util.StringUtils.hasText(dto.getFindingFingerprint())) {
                    dto.setFindingFingerprint(findingFingerprintService.sastFingerprintV3(ctx.getProjectId(), dto));
                }
                aiConclusionBackupService.restoreInto(ctx.getProjectId(), dto.getFindingFingerprint(), dto);
                Long vulnerabilityId = vulnerabilityService.addVulnerabilityReturnId(dto, ctx.getTaskId());
                vulnerabilityRowLanded = vulnerabilityId != null;
                outcome.persistedCount++;
                try {
                    persistArtifactCandidateEvidence(ctx, candidate, vulnerabilityId);
                    outcome.evidencePersistedCount++;
                } catch (Exception evidenceError) {
                    // 证据落库失败不影响漏洞行本身，只降级为"无证据可回放"
                    outcome.evidenceFailureCount++;
                    log.warn("[ScanPipeline] Artifact detector evidence persistence failed projectId={} taskId={}: {}",
                            ctx.getProjectId(), ctx.getTaskId(), evidenceError.getMessage(), evidenceError);
                }
            } catch (Exception persistenceError) {
                outcome.persistenceFailureCount++;
                log.error("[ScanPipeline] Artifact detector finding persistence failed projectId={} taskId={}: {}",
                        ctx.getProjectId(), ctx.getTaskId(), persistenceError.getMessage(), persistenceError);
            }
            return vulnerabilityRowLanded;
        });
        // 与其它通道同一口径：判定为折叠的条数（shadow 下即「若开启会折叠多少」，对拍用）
        outcome.sinkDedupFolded = dedupPlan.stats().getFolded();
        return outcome;
    }

    /** 同 sink 多条检测器行只留一条时，保留行的严重度不低于被折叠行；漏洞行与证据行同步。 */
    private static void applyArtifactSeverityFloor(SastSinkDedupGate.ChannelPlan<ArtifactCandidate> dedupPlan,
                                                   ArtifactCandidate candidate) {
        String floor = dedupPlan.severityFloor(candidate);
        if (floor == null) {
            return;
        }
        if (candidate.dto != null) {
            candidate.dto.setSeverity(floor);
        }
        if (candidate.finding != null) {
            candidate.finding.setSeverity(floor);
        }
    }

    private void decorateArtifactFinding(ScanExecutionContext ctx, VulnerabilityDTO dto, String artifactFilename) {
        if (dto == null) {
            return;
        }
        if (!StringUtils.hasText(dto.getCallGraph())) {
            String resolved = ctx != null
                    ? artifactFindingCallGraphResolver.resolve(ctx.getProjectId(), dto, artifactFilename)
                    : null;
            dto.setCallGraph(StringUtils.hasText(resolved) ? resolved : buildArtifactFindingCallGraph(dto));
        }
        if (!StringUtils.hasText(dto.getSourceLink())
                && StringUtils.hasText(artifactFilename)
                && StringUtils.hasText(dto.getFile())) {
            String line = StringUtils.hasText(dto.getLine()) ? dto.getLine().trim() : "1";
            dto.setSourceLink("entry://" + artifactFilename + "!" + dto.getFile() + "#" + line);
        }
    }

    /**
     * 对具备真实多跳调用链的附加检测结果执行跨方法污点追踪，写入 hit。
     * 单节点 fallback 保留检测器内的单文件污点结论（通常为 true）。
     * 返回污点报告供证据落库复用（verdict/confidence/评分分解），追踪失败时 report 为空仅带告警。
     */
    private ArtifactTaintTrackingOutcome applyArtifactTaintTracking(ScanExecutionContext ctx,
                                                                    List<VulnerabilityDTO> findings) {
        if (ctx == null || findings == null || findings.isEmpty()) {
            return new ArtifactTaintTrackingOutcome(null, null);
        }
        List<Map<String, Object>> engineRows = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> primaryRows = new ArrayList<Map<String, Object>>();
        List<VulnerabilityDTO> multiHopFindings = new ArrayList<VulnerabilityDTO>();
        int extraChainCount = 0;
        for (VulnerabilityDTO dto : findings) {
            Map<String, Object> row = parseCallGraphAsHashMap(dto != null ? dto.getCallGraph() : null);
            if (row == null || !isMultiHopCallGraph(row)) {
                continue;
            }
            Map<String, Object> primary = primaryCallGraphRow(row);
            primaryRows.add(primary);
            engineRows.add(primary);
            multiHopFindings.add(dto);
            if (artifactTaintMultiChainEnabled) {
                // 多调用链模式：mapperCallerGraph.chains 备选链逐条喂引擎，统一聚合到主链 vulnKey
                extraChainCount += appendMapperCallerChainRows(row, primary, engineRows);
            }
        }
        if (engineRows.isEmpty()) {
            log.info("[ScanPipeline] 附加检测结果无多跳调用链，跳过跨方法污点追踪 projectId={} taskId={} findings={}",
                    ctx.getProjectId(), ctx.getTaskId(), findings.size());
            return new ArtifactTaintTrackingOutcome(null, null);
        }

        Map<Long, List<Map<String, Object>>> resultMap = new HashMap<Long, List<Map<String, Object>>>();
        resultMap.put(ARTIFACT_SQL_TAINT_RULE_ID, engineRows);
        try {
            long taintStart = System.currentTimeMillis();
            TaintTrackingReport taintReport = taintTrackingCoordinator.parseDetailed(
                    ctx.projectIdAsInt(), resultMap);
            int applied = 0;
            for (int i = 0; i < multiHopFindings.size(); i++) {
                VulnerabilityDTO dto = multiHopFindings.get(i);
                Map<String, Object> row = primaryRows.get(i);
                Boolean tracked = lookupTaintHit(taintReport.getLegacyVerdicts(),
                        ARTIFACT_SQL_TAINT_RULE_ID, row);
                if (tracked == null) {
                    // 跨方法引擎未产出该链结果时，保留检测器内单文件污点结论
                    continue;
                }
                dto.setHit(tracked);
                String vulnKey = buildTaintVulnKey(row);
                if (StringUtils.hasText(vulnKey)) {
                    Double confidence = taintReport.lookupConfidence(ARTIFACT_SQL_TAINT_RULE_ID, vulnKey);
                    if (confidence != null) {
                        dto.setConfidenceScore(confidence);
                    }
                }
                applied++;
            }
            log.info("[ScanPipeline] 附加检测结果污点追踪完成 projectId={} taskId={} findings={} chains={} extraChains={} applied={} elapsedMs={}",
                    ctx.getProjectId(), ctx.getTaskId(), multiHopFindings.size(), engineRows.size(),
                    extraChainCount, applied, System.currentTimeMillis() - taintStart);
            return new ArtifactTaintTrackingOutcome(taintReport, null);
        } catch (Exception e) {
            log.warn("[ScanPipeline] 附加检测结果污点追踪失败，保留检测器内结论 projectId={} taskId={} msg={}",
                    ctx.getProjectId(), ctx.getTaskId(), e.getMessage());
            return new ArtifactTaintTrackingOutcome(null, AnalysisWarning.builder()
                    .code("ARTIFACT_TAINT_TRACKING_FAILED")
                    .message("附加检测器污点追踪失败，已保留文本检测候选: " + e.getMessage())
                    .stage(ScanStage.SAST_SCAN.name())
                    .severity("ERROR")
                    .count(1)
                    .build());
        }
    }

    /** 附加检测器污点追踪产物：报告（可空）+ 告警（可空）。 */
    private static final class ArtifactTaintTrackingOutcome {
        private final TaintTrackingReport report;
        private final AnalysisWarning warning;

        private ArtifactTaintTrackingOutcome(TaintTrackingReport report, AnalysisWarning warning) {
            this.report = report;
            this.warning = warning;
        }
    }

    /**
     * 附加检测器发现的污点证据落库：把检测器结果（含解析出的调用链）包装为 UnifiedFinding
     * 走统一证据表，令 AVUL 编号能按指纹回放调用链与逐跳判定。
     * 指纹必须对齐 triage 体系（project_findings.fingerprint 同源），否则编号→证据连接结构性失败。
     *
     * <p>TODO-249 起拆成两步：{@link #buildArtifactFindingEvidence}（纯计算，落库前对全部检测器行
     * 先做一遍，折叠判定用它的证据层判定）与 {@link #persistArtifactCandidateEvidence}（落库）。
     * 两步之间只隔折叠选择，计算内容与拆分前逐行相同。</p>
     */
    private List<ArtifactCandidate> evaluateArtifactCandidates(ScanExecutionContext ctx,
                                                               String analysisRunId,
                                                               List<VulnerabilityDTO> findings,
                                                               ArtifactTaintTrackingOutcome taintOutcome) {
        List<ArtifactCandidate> candidates = new ArrayList<ArtifactCandidate>(findings.size());
        for (VulnerabilityDTO dto : findings) {
            ArtifactCandidate candidate = new ArtifactCandidate(dto);
            try {
                buildArtifactFindingEvidence(ctx, analysisRunId, dto, taintOutcome, candidate);
            } catch (Exception buildError) {
                // 与拆分前同一口径：证据构建/落库失败不影响漏洞行本身，只降级为"无证据可回放"，
                // 留到落库阶段按证据失败计数
                candidate.evidenceError = buildError instanceof RuntimeException
                        ? (RuntimeException) buildError
                        : new IllegalStateException(buildError);
            }
            candidates.add(candidate);
        }
        return candidates;
    }

    private void buildArtifactFindingEvidence(ScanExecutionContext ctx,
                                              String analysisRunId,
                                              VulnerabilityDTO dto,
                                              ArtifactTaintTrackingOutcome taintOutcome,
                                              ArtifactCandidate candidate) {
        if (dto == null) {
            return;
        }
        Map<String, Object> row = parseCallGraphAsHashMap(dto.getCallGraph());
        if (row == null) {
            row = parseCallGraphAsHashMap(buildArtifactFindingCallGraph(dto));
        }
        candidate.row = row;
        String vulnKey = buildTaintVulnKey(row);
        TaintTrackingReport report = taintOutcome != null ? taintOutcome.report : null;
        FindingVerdict verdict = null;
        String engineReason = null;
        Double confidence = null;
        TaintConfidencePolicy.ScoreBreakdown breakdown = null;
        if (report != null && StringUtils.hasText(vulnKey)) {
            verdict = report.lookupVerdict(ARTIFACT_SQL_TAINT_RULE_ID, vulnKey);
            engineReason = report.lookupReason(ARTIFACT_SQL_TAINT_RULE_ID, vulnKey);
            confidence = report.lookupConfidence(ARTIFACT_SQL_TAINT_RULE_ID, vulnKey);
            breakdown = report.lookupScoreBreakdown(
                    ARTIFACT_SQL_TAINT_RULE_ID, Collections.singletonList(vulnKey));
        }
        if (verdict == null) {
            // 跨方法引擎未覆盖该链（单节点回退或未产出结果）：保留检测器模式命中结论，标 CANDIDATE 待确认
            verdict = FindingVerdict.CANDIDATE;
            engineReason = "跨方法污点追踪未覆盖该链（检测器单节点/未产出结果），保留模式命中结论待确认";
        }
        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                ctx.getProjectId(),
                ctx.getTaskId(),
                AnalysisEngineCodes.INTERNAL_FAST,
                "artifact-detector+taint-v2",
                null,
                "mybatis-${}",
                row,
                verdict,
                engineReason,
                false,
                confidence,
                breakdown);
        // 检测器语义以 DTO 为准（XML 文件/语句 id 不在 SastRule 表体系内）
        finding.setRuleCode(ARTIFACT_SQL_TAINT_RULE_CODE);
        finding.setTitle(StringUtils.hasText(dto.getName()) ? dto.getName() : dto.getType());
        finding.setDescription(dto.getDescription());
        finding.setRecommendation(dto.getRecommendation());
        finding.setRulePattern(dto.getSlink());
        finding.setType(dto.getType());
        finding.setSeverity(dto.getSeverity());
        finding.setFile(dto.getFile());
        finding.setLine(parseIntegerOrNull(dto.getLine()));
        finding.setMethodName(dto.getMethodName());
        finding.setFindingKey(findingFingerprintService.sastFingerprintV3(ctx.getProjectId(), dto));
        // 逐链污点轨迹：与主通道（SastRuleNeo4jEngine）同口径落库，
        // 修复检测器通道 chains 缺失导致前端路径卡片无状态/置信度徽章的问题
        if (report != null && StringUtils.hasText(vulnKey)) {
            java.util.List<java.util.Map<String, Object>> chainSnapshots = report.lookupChainSnapshots(
                    ARTIFACT_SQL_TAINT_RULE_ID, Collections.singletonList(vulnKey));
            if (!chainSnapshots.isEmpty()) {
                finding.setChains(chainSnapshots);
            }
        }
        // TODO-194：可达性证明终局——与主通道同口径，证明成立时改判 NOT_REACHABLE 只落证据
        if (report != null && StringUtils.hasText(vulnKey)) {
            PrivateMethodReachabilityProver.applyFindingOverride(finding,
                    report.lookupReachabilityProof(ARTIFACT_SQL_TAINT_RULE_ID,
                            Collections.singletonList(vulnKey)));
        }
        candidate.runId = StringUtils.hasText(analysisRunId) ? analysisRunId : "scan-task-" + ctx.getTaskId();
        String boundedCallGraphJson = buildBoundedArtifactCallGraphJson(row);
        candidate.callGraphJson = boundedCallGraphJson != null ? boundedCallGraphJson : dto.getCallGraph();
        candidate.finding = finding;
    }

    private void persistArtifactCandidateEvidence(ScanExecutionContext ctx,
                                                  ArtifactCandidate candidate,
                                                  Long vulnerabilityId) {
        if (candidate.evidenceError != null) {
            throw candidate.evidenceError;
        }
        UnifiedFinding finding = candidate.finding;
        finding.setVulnerabilityId(vulnerabilityId);
        findingEvidencePersistenceService.persist(
                candidate.runId, finding, candidate.callGraphJson, false);
        // 断链整改A：证据层判定回写漏洞行——工件通道落行时只有 legacy hit（默认 PROVEN），
        // 跨方法污点的精细判定（CANDIDATE/INCONCLUSIVE/NOT_REACHABLE 终局）必须同步回
        // 台账口径，否则出现"漏洞行 PROVEN 而证据行 INCONCLUSIVE+降级原因"的分叉
        vulnerabilityService.syncProofStatusFromEvidence(vulnerabilityId,
                finding.getProofStatus() != null ? finding.getProofStatus().name() : null,
                finding.getProofStatus() != null ? finding.getProofStatus().toLegacyHit() : null,
                finding.getConfidenceScore());
    }

    /**
     * 检测器通道的折叠选择（TODO-249）。检测器行没有 {@link FindingVerdictGate}，每条都会落漏洞行，
     * 所以每条都是候选。类身份歧义守卫：多个源文件推出同一个类身份时，这些行不按 sink 折叠
     * （只会少折叠，不会把两个文件的 sink 误并）。
     */
    SastSinkDedupGate.ChannelPlan<ArtifactCandidate> planArtifactSinkDedup(List<ArtifactCandidate> candidates,
                                                                            SastSinkDedupGate.RetainedIndex cpgRetainedIndex) {
        if (sinkDedupGate == null) {
            return SastSinkDedupGate.ChannelPlan.<ArtifactCandidate>inert();
        }
        Map<String, Set<String>> filesByClass = new HashMap<String, Set<String>>();
        for (ArtifactCandidate candidate : candidates) {
            String file = candidate.dto != null ? candidate.dto.getFile() : null;
            String classIdentity = SastSinkDedupGate.classIdentity(null, file);
            if (classIdentity == null || !StringUtils.hasText(file)) {
                continue;
            }
            Set<String> files = filesByClass.get(classIdentity);
            if (files == null) {
                files = new HashSet<String>();
                filesByClass.put(classIdentity, files);
            }
            files.add(file.trim().replace('\\', '/'));
        }
        return sinkDedupGate.plan(SastSinkDedupGate.CHANNEL_ARTIFACT_DETECTOR, candidates,
                candidate -> artifactDedupCandidate(candidate, filesByClass), cpgRetainedIndex);
    }

    private SastSinkDedupGate.Candidate artifactDedupCandidate(ArtifactCandidate candidate,
                                                                Map<String, Set<String>> filesByClass) {
        VulnerabilityDTO dto = candidate.dto;
        UnifiedFinding finding = candidate.finding;
        // 证据 finding 没构建出来的行拿不到证据层判定：不参与折叠
        if (dto == null || finding == null) {
            return null;
        }
        String type = finding.getType();
        String file = dto.getFile();
        String classIdentity = SastSinkDedupGate.classIdentity(null, file);
        Set<String> files = classIdentity != null ? filesByClass.get(classIdentity) : null;
        boolean ambiguousClass = files != null && files.size() > 1;
        String sinkKey = ambiguousClass ? null
                : SastSinkDedupGate.sinkKey(type, null, file, finding.getLine());
        String chainKey = null;
        if (candidate.row != null && isMultiHopCallGraph(candidate.row)) {
            chainKey = SastCallChainQueryService.chainKeyOfRow(primaryCallGraphRow(candidate.row));
            if (!StringUtils.hasText(chainKey)) {
                // 多跳但链身份读不出：无法证明与 CPG 行是同一条链，不参与折叠
                chainKey = null;
                sinkKey = null;
            }
        }
        return SastSinkDedupGate.Candidate.of(type, sinkKey, chainKey, dto.getSlink(),
                finding.getProofStatus(), finding.getConfidenceScore(), finding.getSeverity());
    }

    /** 一条检测器行的预评估产物：证据 finding、调用图行与落库所需上下文。 */
    private static final class ArtifactCandidate {
        private final VulnerabilityDTO dto;
        private Map<String, Object> row;
        private UnifiedFinding finding;
        private String callGraphJson;
        private String runId;
        private RuntimeException evidenceError;

        ArtifactCandidate(VulnerabilityDTO dto) {
            this.dto = dto;
        }
    }

    /** 证据 envelope 内 callGraph 的备选链数上限：主链必须完整（finding.evidence 已承载），
     *  mapperCallerGraph 备选链只保留头部，超限以 chainsTotal/chainsTruncated 标注，
     *  防止热点 mapper 的上百条备选链把 evidence_json 撑到列上限。 */
    private static final int EVIDENCE_CALLGRAPH_MAX_CHAINS = 10;

    /** 超限时返回裁剪后的 callGraph JSON；未超限返回 null（沿用原始 JSON，避免多余序列化）。 */
    @SuppressWarnings("unchecked")
    private static String buildBoundedArtifactCallGraphJson(Map<String, Object> row) {
        if (row == null || !(row.get("mapperCallerGraph") instanceof Map)) {
            return null;
        }
        Map<String, Object> mapperGraph = (Map<String, Object>) row.get("mapperCallerGraph");
        Object chainsObj = mapperGraph.get("chains");
        if (!(chainsObj instanceof List)) {
            return null;
        }
        List<Object> chains = (List<Object>) chainsObj;
        if (chains.size() <= EVIDENCE_CALLGRAPH_MAX_CHAINS) {
            return null;
        }
        Map<String, Object> boundedGraph = new LinkedHashMap<String, Object>(mapperGraph);
        boundedGraph.put("chains",
                new ArrayList<Object>(chains.subList(0, EVIDENCE_CALLGRAPH_MAX_CHAINS)));
        boundedGraph.put("chainsTotal", Integer.valueOf(chains.size()));
        boundedGraph.put("chainsTruncated", Boolean.TRUE);
        Map<String, Object> boundedRow = new LinkedHashMap<String, Object>(row);
        boundedRow.put("mapperCallerGraph", boundedGraph);
        return JSONObject.toJSONString(boundedRow);
    }

    private static Integer parseIntegerOrNull(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        try {
            return Integer.valueOf(value.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static boolean isMultiHopCallGraph(Map<String, Object> row) {
        Object relationship = row.get("relationship");
        return relationship instanceof String && ((String) relationship).contains("->");
    }

    static Map<String, Object> primaryCallGraphRow(Map<String, Object> row) {
        Map<String, Object> primary = new HashMap<String, Object>();
        if (row == null) {
            return primary;
        }
        Object relationshipObj = row.get("relationship");
        if (!(relationshipObj instanceof String)) {
            return primary;
        }
        String relationship = (String) relationshipObj;
        primary.put("relationship", relationship);
        String[] variables = relationship.split("->");
        for (String variable : variables) {
            if (StringUtils.hasText(variable) && row.containsKey(variable)) {
                primary.put(variable, row.get(variable));
            }
        }
        copyIfPresent(row, primary, "sinkPattern");
        copyIfPresent(row, primary, "sanitizerPattern");
        copyIfPresent(row, primary, "localTaintVerdict");
        copyIfPresent(row, primary, "localTaintReason");
        copyIfPresent(row, primary, "localSinkLine");
        return primary;
    }

    private static void copyIfPresent(Map<String, Object> source,
                                      Map<String, Object> target,
                                      String key) {
        if (source != null && target != null && source.containsKey(key)) {
            target.put(key, source.get(key));
        }
    }

    /**
     * 多调用链模式：把 mapperCallerGraph.chains 的备选调用链逐条构造为引擎链行并追加到 engineRows。
     *
     * <p>备选链首节点（入口）各不相同，若不处理会被引擎拆成多个 vulnKey 各自的 summary，
     * 与"一个漏洞一份追踪结论"的口径分裂。因此所有备选链统一覆盖主链 vulnKey 锚点
     * （仅链首 className/name/line 键三元组），使多链聚合进同一个 ChainTraceSummary，
     * verdict 按 strongest-wins 合并，与主通道（SastRuleNeo4jEngine）多链口径一致。</p>
     *
     * <p>链数上限对齐 {@link #EVIDENCE_CALLGRAPH_MAX_CHAINS}（主链已占 1 条），超限截断并记日志。</p>
     *
     * @return 实际追加的备选链数
     */
    @SuppressWarnings("unchecked")
    static int appendMapperCallerChainRows(Map<String, Object> row,
                                           Map<String, Object> primary,
                                           List<Map<String, Object>> engineRows) {
        if (row == null || primary == null || engineRows == null) {
            return 0;
        }
        Object graphObj = row.get("mapperCallerGraph");
        if (!(graphObj instanceof Map)) {
            return 0;
        }
        Object chainsObj = ((Map<String, Object>) graphObj).get("chains");
        if (!(chainsObj instanceof List)) {
            return 0;
        }
        String primaryRelationship = primary.get("relationship") instanceof String
                ? (String) primary.get("relationship") : "";
        Set<String> seenRelationships = new HashSet<String>();
        seenRelationships.add(primaryRelationship);
        int budget = EVIDENCE_CALLGRAPH_MAX_CHAINS - 1;
        int appended = 0;
        int skippedByBudget = 0;
        for (Object chainObj : (List<Object>) chainsObj) {
            if (!(chainObj instanceof Map)) {
                continue;
            }
            Map<String, Object> chain = (Map<String, Object>) chainObj;
            Object relationshipObj = chain.get("relationship");
            if (!(relationshipObj instanceof String) || !StringUtils.hasText((String) relationshipObj)) {
                continue;
            }
            // 与主链或已追加备选链重复的路径不再追踪
            if (!seenRelationships.add((String) relationshipObj)) {
                continue;
            }
            if (budget <= 0) {
                skippedByBudget++;
                continue;
            }
            Map<String, Object> chainRow = primaryCallGraphRow(chain);
            if (chainRow.isEmpty()) {
                continue;
            }
            // 备选链自身不携带链级上下文时继承父行（sink/sanitizer/本地污点结论）
            inheritIfAbsent(row, chainRow, "sinkPattern");
            inheritIfAbsent(row, chainRow, "sanitizerPattern");
            inheritIfAbsent(row, chainRow, "localTaintVerdict");
            inheritIfAbsent(row, chainRow, "localTaintReason");
            inheritIfAbsent(row, chainRow, "localSinkLine");
            overrideVulnKeyAnchor(chainRow, primary);
            engineRows.add(chainRow);
            appended++;
            budget--;
        }
        if (skippedByBudget > 0) {
            log.warn("[ScanPipeline] mapper 备选调用链超上限截断 maxChains={} skipped={} primary={}",
                    EVIDENCE_CALLGRAPH_MAX_CHAINS, skippedByBudget, primaryRelationship);
        }
        return appended;
    }

    private static void inheritIfAbsent(Map<String, Object> source,
                                        Map<String, Object> target,
                                        String key) {
        if (source != null && target != null && !target.containsKey(key) && source.containsKey(key)) {
            target.put(key, source.get(key));
        }
    }

    /**
     * 统一 vulnKey 锚点：把备选链首节点的 className/name/line 覆盖为主链链首的值。
     * 仅覆盖键三元组，保留 logicalId/id —— 引擎逐跳追踪与链轨迹（chainNodes）使用 logicalId，
     * 前端按入口 logicalId 匹配路径，均不受影响；只有 vulnKey 派生读取该三元组。
     * 覆盖发生在拷贝上，不污染原始 callGraph 树。
     */
    @SuppressWarnings("unchecked")
    private static void overrideVulnKeyAnchor(Map<String, Object> chainRow, Map<String, Object> primary) {
        Object relationshipObj = chainRow.get("relationship");
        Object primaryRelationshipObj = primary.get("relationship");
        if (!(relationshipObj instanceof String) || !(primaryRelationshipObj instanceof String)) {
            return;
        }
        String firstVar = ((String) relationshipObj).split("->", 2)[0];
        String primaryFirstVar = ((String) primaryRelationshipObj).split("->", 2)[0];
        Object chainNodeObj = chainRow.get(firstVar);
        Object primaryNodeObj = primary.get(primaryFirstVar);
        if (!(chainNodeObj instanceof Map) || !(primaryNodeObj instanceof Map)) {
            return;
        }
        Object chainPropsObj = ((Map<String, Object>) chainNodeObj).get("properties");
        Object primaryPropsObj = ((Map<String, Object>) primaryNodeObj).get("properties");
        if (!(chainPropsObj instanceof Map) || !(primaryPropsObj instanceof Map)) {
            return;
        }
        Map<String, Object> primaryProps = (Map<String, Object>) primaryPropsObj;
        Map<String, Object> propsCopy = new HashMap<String, Object>((Map<String, Object>) chainPropsObj);
        propsCopy.put("className", primaryProps.get("className"));
        propsCopy.put("name", primaryProps.get("name"));
        propsCopy.put("line", primaryProps.get("line"));
        Map<String, Object> nodeCopy = new HashMap<String, Object>((Map<String, Object>) chainNodeObj);
        nodeCopy.put("properties", propsCopy);
        chainRow.put(firstVar, nodeCopy);
    }

    private static Boolean lookupTaintHit(Map<String, Boolean> taintHitMap,
                                          Long ruleId,
                                          Map<String, Object> row) {
        if (taintHitMap == null || taintHitMap.isEmpty() || row == null) {
            return null;
        }
        String vulnKey = buildTaintVulnKey(row);
        if (StringUtils.hasText(vulnKey)) {
            Boolean verdict = TaintFindingKeys.lookup(taintHitMap, ruleId, vulnKey);
            if (verdict != null) {
                return verdict;
            }
        }
        // 兼容引擎侧 className/name/line 空值或类型差异导致的键不一致
        for (Map.Entry<String, Boolean> entry : taintHitMap.entrySet()) {
            if (entry.getKey() != null && entry.getKey().contains("null")) {
                continue;
            }
            if (vulnKey != null && (vulnKey.equals(entry.getKey())
                    || TaintFindingKeys.qualified(ruleId, vulnKey).equals(entry.getKey()))) {
                return entry.getValue();
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static String buildTaintVulnKey(Map<String, Object> row) {
        if (row == null) {
            return "";
        }
        Object relationshipObj = row.get("relationship");
        if (!(relationshipObj instanceof String) || !StringUtils.hasText((String) relationshipObj)) {
            return "";
        }
        String firstVar = ((String) relationshipObj).split("->", 2)[0];
        Object nodeObj = row.get(firstVar);
        if (!(nodeObj instanceof Map)) {
            return "";
        }
        Object propsObj = ((Map<?, ?>) nodeObj).get("properties");
        if (!(propsObj instanceof Map)) {
            return "";
        }
        Map<?, ?> props = (Map<?, ?>) propsObj;
        String className = props.get("className") != null ? String.valueOf(props.get("className")) : "";
        String methodName = props.get("name") != null ? String.valueOf(props.get("name")) : "";
        String line = props.get("line") != null ? String.valueOf(props.get("line")) : "";
        return className + ":" + methodName + ":" + line;
    }

    /**
     * 将 callGraph JSON 转为嵌套 {@link HashMap}，满足污点引擎 {@code instanceof HashMap} 约束。
     */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseCallGraphAsHashMap(String callGraphJson) {
        if (!StringUtils.hasText(callGraphJson)) {
            return null;
        }
        try {
            Object parsed = JSONObject.parse(callGraphJson);
            Object converted = toNestedHashMap(parsed);
            if (converted instanceof Map) {
                return (Map<String, Object>) converted;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static Object toNestedHashMap(Object value) {
        if (value instanceof Map) {
            HashMap<String, Object> copy = new HashMap<String, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (entry.getKey() == null) {
                    continue;
                }
                copy.put(String.valueOf(entry.getKey()), toNestedHashMap(entry.getValue()));
            }
            return copy;
        }
        if (value instanceof List) {
            List<Object> copy = new ArrayList<Object>();
            for (Object item : (List<?>) value) {
                copy.add(toNestedHashMap(item));
            }
            return copy;
        }
        // 污点引擎对 properties 做 HashMap<String,String> 取值，统一转为字符串避免 ClassCastException
        return value == null ? null : String.valueOf(value);
    }

    private String buildArtifactFindingCallGraph(VulnerabilityDTO dto) {
        Map<String, Object> callGraph = new HashMap<String, Object>();
        callGraph.put("relationship", "x");

        Map<String, Object> node = new HashMap<String, Object>();
        node.put("name", StringUtils.hasText(dto.getMethodName()) ? dto.getMethodName() : dto.getType());

        Map<String, String> props = new HashMap<String, String>();
        props.put("id", buildArtifactFindingLogicalId(dto));
        props.put("logicalId", buildArtifactFindingLogicalId(dto));
        props.put("className", dto.getFile() != null ? dto.getFile() : "");
        props.put("name", dto.getMethodName() != null ? dto.getMethodName() : "");
        props.put("line", dto.getLine() != null ? dto.getLine() : "");
        node.put("properties", props);

        callGraph.put("x", node);
        return JSONObject.toJSONString(callGraph);
    }

    private String buildArtifactFindingLogicalId(VulnerabilityDTO dto) {
        String file = dto.getFile() != null ? dto.getFile() : "";
        String methodName = dto.getMethodName() != null ? dto.getMethodName() : "";
        String line = dto.getLine() != null ? dto.getLine() : "";
        return file + "#" + methodName + "#" + line;
    }

    private ArtifactDetectorBatchResult runArtifactDetectorWithTimeout(ScanExecutionContext ctx,
                                                                       Path artifactPath,
                                                                       IncrementalScanPlan incrementalPlan)
            throws IOException {
        final int timeoutSeconds = normalizeArtifactDetectorStageTimeoutSeconds();
        final Future<ArtifactDetectorBatchResult> future;
        try {
            future = scanStageExecutorService.submit(
                    ScanStageExecutorService.Stage.ARTIFACT_COORDINATOR,
                    () -> {
                        try (ScanResourceGovernor.ResourcePermit ignored = scanResourceGovernor.acquire(
                                ScanResourceGovernor.Stage.ARTIFACT_DETECTOR,
                                ctx.getProjectId(),
                                ctx.getTaskId())) {
                            List<VulnerabilityDTO> collected = new ArrayList<VulnerabilityDTO>();
                            ArtifactDetectorScanResult scanResult =
                                    artifactSimpleDetectorScanService.scanAndCollectDetailed(
                                            ctx, artifactPath, incrementalPlan, collected);
                            return new ArtifactDetectorBatchResult(scanResult, collected);
                        } catch (OutOfMemoryError oom) {
                            log.error("[ScanPipeline] Artifact detector out of memory, degraded projectId={} taskId={}",
                                    ctx.getProjectId(), ctx.getTaskId(), oom);
                            return ArtifactDetectorBatchResult.degraded(
                                    "ARTIFACT_DETECTOR_OOM",
                                    "附加检测器内存不足，已停止该阶段；主扫描结果保留但覆盖不完整");
                        } catch (ScanResourceBusyException busy) {
                            log.warn("[ScanPipeline] Artifact detector resource busy projectId={} taskId={}: {}",
                                    ctx.getProjectId(), ctx.getTaskId(), busy.getMessage());
                            return ArtifactDetectorBatchResult.degraded(
                                    "ARTIFACT_DETECTOR_RESOURCE_BUSY",
                                    "附加检测器资源繁忙，本次未完整执行");
                        }
                    });
        } catch (RejectedExecutionException rejected) {
            log.warn("[ScanPipeline] Artifact detector coordinator saturated projectId={} taskId={}: {}",
                    ctx.getProjectId(), ctx.getTaskId(), rejected.getMessage());
            return ArtifactDetectorBatchResult.degraded(
                    "ARTIFACT_DETECTOR_QUEUE_REJECTED",
                    "附加检测器队列繁忙，本次未执行");
        }
        try {
            ArtifactDetectorBatchResult batch = future.get(timeoutSeconds, TimeUnit.SECONDS);
            return batch != null ? batch : ArtifactDetectorBatchResult.degraded(
                    "ARTIFACT_DETECTOR_EMPTY_RESULT",
                    "附加检测器未返回结果，完整性无法确认");
        } catch (TimeoutException timeout) {
            boolean cancelledBeforeStart = scanStageExecutorService.cancelIfQueued(
                    ScanStageExecutorService.Stage.ARTIFACT_COORDINATOR, future);
            log.warn("[ScanPipeline] Artifact detector timeout projectId={} taskId={} timeoutSeconds={} "
                            + "cancelledBeforeStart={} ignoredPartialFindings=true",
                    ctx.getProjectId(), ctx.getTaskId(), timeoutSeconds, cancelledBeforeStart);
            return ArtifactDetectorBatchResult.degraded(
                    "ARTIFACT_DETECTOR_TIMEOUT",
                    "附加检测器超时（" + timeoutSeconds + "s），本次结果不完整");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("附加安全规则扫描被中断", interrupted);
        } catch (java.util.concurrent.ExecutionException execution) {
            Throwable cause = execution.getCause();
            if (cause instanceof IOException) {
                throw (IOException) cause;
            }
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new IOException("附加安全规则扫描失败: " + (cause != null ? cause.getMessage() : execution.getMessage()), cause);
        }
    }

    private static final class ArtifactDetectorBatchResult {
        private final int count;
        private final List<VulnerabilityDTO> findings;
        private final List<AnalysisWarning> warnings;
        private final ArtifactDetectorScanResult scanResult;

        private ArtifactDetectorBatchResult(ArtifactDetectorScanResult scanResult,
                                            List<VulnerabilityDTO> findings) {
            this(scanResult, findings, scanResult != null
                    ? scanResult.getWarnings()
                    : Collections.<AnalysisWarning>emptyList());
        }

        private ArtifactDetectorBatchResult(ArtifactDetectorScanResult scanResult,
                                            List<VulnerabilityDTO> findings,
                                            List<AnalysisWarning> warnings) {
            this.scanResult = scanResult != null ? scanResult : ArtifactDetectorScanResult.empty();
            this.count = this.scanResult.getFindingCount();
            this.findings = findings != null ? findings : Collections.<VulnerabilityDTO>emptyList();
            this.warnings = warnings != null ? warnings : Collections.<AnalysisWarning>emptyList();
        }

        private static ArtifactDetectorBatchResult degraded(String code, String message) {
            return degraded(code, message, "ERROR");
        }

        private static ArtifactDetectorBatchResult degraded(String code,
                                                            String message,
                                                            String severity) {
            return new ArtifactDetectorBatchResult(
                    ArtifactDetectorScanResult.empty(),
                    Collections.<VulnerabilityDTO>emptyList(),
                    Collections.singletonList(AnalysisWarning.builder()
                            .code(code)
                            .message(message)
                            .stage(ScanStage.SAST_SCAN.name())
                            .severity(severity)
                            .count(1)
                            .build()));
        }
    }

    private static final class ArtifactDetectorStageResult {
        private final int candidateCount;
        private final int persistedCount;
        private final List<AnalysisWarning> warnings;
        private final Map<String, Object> scanMetrics;

        private ArtifactDetectorStageResult(int candidateCount,
                                            int persistedCount,
                                            List<AnalysisWarning> warnings,
                                            Map<String, Object> scanMetrics) {
            this.candidateCount = Math.max(0, candidateCount);
            this.persistedCount = Math.max(0, persistedCount);
            this.warnings = warnings != null
                    ? warnings
                    : Collections.<AnalysisWarning>emptyList();
            this.scanMetrics = scanMetrics != null
                    ? scanMetrics
                    : Collections.<String, Object>emptyMap();
        }
    }

    private int normalizeArtifactDetectorStageTimeoutSeconds() {
        if (artifactDetectorStageTimeoutSeconds < 30) {
            return 30;
        }
        return Math.min(artifactDetectorStageTimeoutSeconds, 1800);
    }
}
