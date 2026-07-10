package com.codeaudit.code_audit_backend.scan;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.SastRuleNeo4jEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.component.ComponentPersistenceService;
import com.codeaudit.code_audit_backend.component.ComponentScanEngine;
import com.codeaudit.code_audit_backend.component.ComponentScanResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeResult;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingRegistryProperties;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlanner;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanResultMerger;
import com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.license.LicenseGuard;
import com.codeaudit.code_audit_backend.audit.codeql.CodeQlEngine;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * 统一扫描流水线：PREPARE → PARSE_CALLGRAPH? → SAST_SCAN → COMPONENT_SCAN → PERSIST。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ScanPipelineWorker {

    private final ProjectConfigService projectConfigService;
    private final ProjectService projectService;
    private final SastRuleNeo4jEngine sastRuleNeo4jEngine;
    private final CodeQlEngine codeQlEngine;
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
    private final VulnerabilityService vulnerabilityService;

    /** 附加 SQL 注入结果在污点引擎中的合成 ruleId（与内置 SAST 规则 ID 空间隔离）。 */
    private static final Long ARTIFACT_SQL_TAINT_RULE_ID = -1001L;

    @Value("${scan.component.stage-timeout-seconds:300}")
    private int componentScanStageTimeoutSeconds;

    @Value("${scan.artifact-detector.stage-timeout-seconds:180}")
    private int artifactDetectorStageTimeoutSeconds;

    public ScanPipelineResult run(ScanExecutionContext ctx) throws Exception {
        licenseGuard.requireValid();
        ScanProgressReporter reporter = ctx.getProgressReporter();

        reporter.update(2, ScanStage.PREPARE, "校验项目配置...");
        reporter.checkCancelled();

        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(ctx.getProjectId());
        if (config == null || !StringUtils.hasText(config.getFileUuid())) {
            throw new IllegalStateException("项目配置缺失或未上传代码包，请先完成项目配置与上传");
        }

        String artifactFilename = resolveArtifactFilename(config.getFileUuid(), ctx.getProjectId());
        Path artifactPath = callGraphParseService.resolveUploadedArtifactPath(artifactFilename);
        if (artifactPath == null) {
            throw new IllegalStateException("上传制品不存在或已被删除: " + artifactFilename);
        }

        callGraphParseService.assertArtifactIntegrity(artifactPath, artifactFilename, ctx.getProjectId());

        ScanOptions scanOptions = ctx.getScanOptions();
        IncrementalScanPlan incrementalPlan = incrementalScanPlanner.plan(
                ctx.getProjectId(), artifactPath, scanOptions, ctx.getTriggerSource());
        log.info("[ScanPipeline] 增量规划 projectId={} taskId={} mode={} reason={} changedFiles={}",
                ctx.getProjectId(), ctx.getTaskId(), incrementalPlan.getMode(),
                incrementalPlan.getReason(), incrementalPlan.safeChangedFiles().size());

        if (ctx.isOverwrite()) {
            reporter.update(3, ScanStage.PREPARE, "清理图数据与组件快照（保留漏洞运营台账）...");
            sastRuleNeo4jEngine.prepareProjectRescan(ctx.getProjectId());
            componentPersistenceService.deleteByProjectId(ctx.getProjectId());
            callGraphCacheService.invalidateCallGraph(ctx.getProjectId());
            incrementalPlan = IncrementalScanPlan.fullScan("overwrite=true 强制全量");
        }

        reporter.update(5, ScanStage.PREPARE, "准备完成");
        reporter.checkCancelled();

        Map<Long, List<Map<String, Object>>> result = new java.util.HashMap<Long, List<Map<String, Object>>>();

        if (incrementalPlan.isIdenticalReplay()) {
            reporter.update(80, ScanStage.SAST_SCAN, "制品与基线一致，复用扫描结果...");
            incrementalScanResultMerger.mergeBaselineResults(
                    ctx.getProjectId(), ctx.getTaskId(), incrementalPlan);
        } else {
            boolean needCallGraph = shouldParseCallGraph(ctx);
            if (needCallGraph) {
                String contentSha256 = resolveContentSha256(ctx.getProjectId());
                if (incrementalPlan.isIncremental()) {
                    reporter.update(6, ScanStage.PARSE_CALLGRAPH, "增量更新调用图（变更文件）...");
                    CallGraphProgressListener listener = new CallGraphProgressListener() {
                        @Override
                        public void onProgress(double parsePhasePercent, String message) {
                            reporter.update(mapCallGraphProgress(parsePhasePercent), ScanStage.PARSE_CALLGRAPH, message);
                        }
                    };
                    CallGraphParseStats incrementalStats = callGraphParseService.parseCallGraphIncremental(
                            ctx.getProjectId(), artifactFilename, incrementalPlan, listener);
                    reportCallGraphParseStats(ctx, incrementalStats, "增量");
                    callGraphCacheService.markCallGraphBuilt(ctx.getProjectId(), contentSha256);
                    reporter.update(45, ScanStage.PARSE_CALLGRAPH, buildCallGraphCompleteMessage(incrementalStats));
                } else if (!ctx.isOverwrite() && callGraphCacheService.canReuseCallGraph(ctx.getProjectId(), contentSha256)) {
                    reporter.update(45, ScanStage.SAST_SCAN, "制品未变化，复用已有调用图，开始 SAST...");
                    log.info("[ScanPipeline] PARSE_CALLGRAPH 跳过重建 projectId={} taskId={} sha256={}",
                            ctx.getProjectId(), ctx.getTaskId(), contentSha256);
                } else {
                    reporter.update(6, ScanStage.PARSE_CALLGRAPH, "开始构建调用图...");
                    log.info("[ScanPipeline] PARSE_CALLGRAPH 开始 projectId={} taskId={} artifact={}",
                            ctx.getProjectId(), ctx.getTaskId(), artifactFilename);
                    CallGraphProgressListener listener = new CallGraphProgressListener() {
                        @Override
                        public void onProgress(double parsePhasePercent, String message) {
                            reporter.update(mapCallGraphProgress(parsePhasePercent), ScanStage.PARSE_CALLGRAPH, message);
                        }
                    };
                    CallGraphParseStats fullStats = callGraphParseService.parseCallGraph(
                            ctx.getProjectId(), artifactFilename, listener);
                    reportCallGraphParseStats(ctx, fullStats, "全量");
                    callGraphCacheService.markCallGraphBuilt(ctx.getProjectId(), contentSha256);
                    reporter.update(45, ScanStage.PARSE_CALLGRAPH, buildCallGraphCompleteMessage(fullStats));
                    log.info("[ScanPipeline] PARSE_CALLGRAPH 完成 projectId={} taskId={} {}",
                            ctx.getProjectId(), ctx.getTaskId(), fullStats.toLogLine());
                }
                reporter.checkCancelled();
            } else {
                log.info("[ScanPipeline] PARSE_CALLGRAPH 跳过 projectId={} taskId={} engine={} skipCallGraph={}",
                        ctx.getProjectId(), ctx.getTaskId(), ctx.getEngine(), ctx.isSkipCallGraph());
            }

            reporter.update(46, ScanStage.SAST_SCAN, "开始 SAST 扫描...");
            log.info("[ScanPipeline] SAST_SCAN 开始 projectId={} taskId={} engine={} incremental={}",
                    ctx.getProjectId(), ctx.getTaskId(), ctx.getEngine(), incrementalPlan.isIncremental());
            if (ctx.isCodeQlEngine()) {
                result = codeQlEngine.executeForTask(ctx);
            } else {
                result = sastRuleNeo4jEngine.executeForTask(ctx, incrementalPlan);
                persistArtifactDetectorFindings(ctx, artifactPath, incrementalPlan);
            }
            if (incrementalPlan.isIncremental()) {
                reporter.update(80, ScanStage.SAST_SCAN, "合并增量基线结果...");
                long mergeStart = System.currentTimeMillis();
                incrementalScanResultMerger.mergeBaselineResults(
                        ctx.getProjectId(), ctx.getTaskId(), incrementalPlan);
                log.info("[ScanPipeline] 增量基线合并完成 projectId={} taskId={} elapsedMs={}",
                        ctx.getProjectId(), ctx.getTaskId(), System.currentTimeMillis() - mergeStart);
            }
            log.info("[ScanPipeline] SAST_SCAN 完成 projectId={} taskId={} ruleGroups={} candidateVulns={}",
                    ctx.getProjectId(), ctx.getTaskId(),
                    result != null ? result.size() : 0,
                    countCandidateVulns(result));
            reporter.checkCancelled();
        }

        ComponentScanResult componentScanResult = null;
        if (!incrementalPlan.shouldSkipComponentScan()) {
            try {
                componentScanResult = runComponentScanWithTimeout(ctx, artifactPath);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw interrupted;
            } catch (Exception componentEx) {
                log.warn("Component scan failed taskId={} projectId={}: {}",
                        ctx.getTaskId(), ctx.getProjectId(), componentEx.getMessage());
                componentScanResult = ComponentScanResult.failed(componentEx.getMessage());
            }
            reporter.checkCancelled();
        } else {
            log.info("[ScanPipeline] COMPONENT_SCAN 跳过 projectId={} taskId={} reason={}",
                    ctx.getProjectId(), ctx.getTaskId(), incrementalPlan.getReason());
        }

        if (shouldClearTaskComponentSnapshots(ctx, incrementalPlan, componentScanResult)) {
            componentPersistenceService.deleteByAuditTaskId(ctx.getTaskId());
            log.info("[ScanPipeline] 已清除本任务组件快照 projectId={} taskId={}",
                    ctx.getProjectId(), ctx.getTaskId());
        }

        reporter.update(94, ScanStage.PERSIST, "汇总扫描结果...");
        projectService.updateProjectAuditCompleted(ctx.getProjectId(), true);

        FindingMergeResult mergeResult = null;
        if (findingRegistryProperties.isRegistryEnabled() && findingRegistryProperties.isMergeOnPersist()) {
            reporter.update(96, ScanStage.PERSIST, "合并漏洞台账...");
            mergeResult = findingMergeService.mergeTask(ctx.getProjectId(), ctx.getTaskId());
            reporter.update(98, ScanStage.PERSIST, "漏洞台账合并完成...");
            vulnOpsFindingSyncService.syncProjectIfEnabled(ctx.getProjectId(), ctx.getTaskId());
        }

        ScanPipelineResult pipelineResult = ScanPipelineResult.fromCombined(result, componentScanResult, mergeResult);
        projectScanModeService.onScanSucceeded(ctx.getProjectId());
        reporter.update(100, ScanStage.COMPLETED, "扫描完成");
        log.info("Scan pipeline completed taskId={} projectId={} ruleGroups={} vulns={} components={} componentVulns={}",
                ctx.getTaskId(), ctx.getProjectId(), pipelineResult.getRuleGroupCount(),
                pipelineResult.getTotalVulnerabilities(),
                componentScanResult != null ? componentScanResult.getTotalComponents() : 0,
                componentScanResult != null ? componentScanResult.getTotalComponentVulns() : 0);
        return pipelineResult;
    }

    private boolean shouldClearTaskComponentSnapshots(ScanExecutionContext ctx,
                                                      IncrementalScanPlan incrementalPlan,
                                                      ComponentScanResult componentScanResult) {
        if (!isComponentScanEnabled(ctx.getProjectId())) {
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

    private boolean isComponentScanEnabled(Long projectId) {
        if (projectId == null) {
            return false;
        }
        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        return projectConfig != null && Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities());
    }

    private ComponentScanResult runComponentScanWithTimeout(final ScanExecutionContext ctx,
                                                           final Path artifactPath) throws Exception {
        final int timeoutSeconds = normalizeComponentScanStageTimeoutSeconds();
        ExecutorService executor = Executors.newSingleThreadExecutor(new ThreadFactory() {
            @Override
            public Thread newThread(Runnable runnable) {
                Thread thread = new Thread(runnable, "component-scan-task-" + ctx.getTaskId());
                thread.setDaemon(true);
                return thread;
            }
        });
        Future<ComponentScanResult> future = executor.submit(() -> componentScanEngine.scan(ctx, artifactPath));
        try {
            return future.get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException timeout) {
            future.cancel(true);
            String message = "SCA 阶段超时（" + timeoutSeconds + "s），已跳过组件扫描以保留 SAST 结果";
            log.warn("Component scan timeout taskId={} projectId={} timeoutSeconds={}",
                    ctx.getTaskId(), ctx.getProjectId(), timeoutSeconds);
            return ComponentScanResult.failed(message);
        } finally {
            executor.shutdownNow();
        }
    }

    private int normalizeComponentScanStageTimeoutSeconds() {
        if (componentScanStageTimeoutSeconds < 30) {
            return 30;
        }
        return Math.min(componentScanStageTimeoutSeconds, 1800);
    }

    private boolean shouldParseCallGraph(ScanExecutionContext ctx) {
        if (ctx.isSkipCallGraph()) {
            return false;
        }
        if (ctx.isCodeQlEngine()) {
            return false;
        }
        return ctx.isBuiltinEngine();
    }

    private String resolveArtifactFilename(String fileUuid, Long projectId) {
        if (fileUuid.contains(".") || fileUuid.contains("/")) {
            return fileUuid.replace('\\', '/');
        }
        Optional<FileInfo> byProject = fileInfoService.getFileInfoByProjectId(projectId);
        if (byProject.isPresent()) {
            FileInfo info = byProject.get();
            if (StringUtils.hasText(info.getFilePath())) {
                return Paths.get(info.getFilePath()).getFileName().toString();
            }
        }
        Optional<FileInfo> byUuid = fileInfoService.getFileInfoByUuid(fileUuid);
        if (byUuid.isPresent() && StringUtils.hasText(byUuid.get().getFilePath())) {
            return Paths.get(byUuid.get().getFilePath()).getFileName().toString();
        }
        return fileUuid + ".zip";
    }

    private String resolveContentSha256(Long projectId) {
        Optional<FileInfo> fileInfo = fileInfoService.getFileInfoByProjectId(projectId);
        if (fileInfo.isPresent() && StringUtils.hasText(fileInfo.get().getContentSha256())) {
            return fileInfo.get().getContentSha256();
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

    private void persistArtifactDetectorFindings(ScanExecutionContext ctx,
                                                 Path artifactPath,
                                                 IncrementalScanPlan incrementalPlan) throws IOException {
        ScanProgressReporter reporter = ctx.getProgressReporter();
        if (reporter != null) {
            reporter.update(79, ScanStage.SAST_SCAN, "执行附加 SQL 注入扫描...");
        }
        long detectorStart = System.currentTimeMillis();
        List<VulnerabilityDTO> findings = new java.util.ArrayList<VulnerabilityDTO>();
        int count = runArtifactDetectorWithTimeout(ctx, artifactPath, incrementalPlan, findings);
        long detectorElapsed = System.currentTimeMillis() - detectorStart;
        if (count <= 0) {
            if (reporter != null) {
                reporter.update(80, ScanStage.SAST_SCAN, "附加 SQL 注入扫描完成");
            }
            log.info("[ScanPipeline] Artifact detector completed without findings projectId={} taskId={} elapsedMs={}",
                    ctx.getProjectId(), ctx.getTaskId(), detectorElapsed);
            return;
        }
        long persistStart = System.currentTimeMillis();
        String artifactFilename = artifactPath != null && artifactPath.getFileName() != null
                ? artifactPath.getFileName().toString()
                : "";
        for (VulnerabilityDTO dto : findings) {
            decorateArtifactFinding(ctx, dto, artifactFilename);
        }
        applyArtifactTaintTracking(ctx, findings);
        for (VulnerabilityDTO dto : findings) {
            vulnerabilityService.addVulnerabilityReturnId(dto, ctx.getTaskId());
        }
        if (reporter != null) {
            reporter.update(80, ScanStage.SAST_SCAN, "附加 SQL 注入扫描完成");
        }
        log.info("[ScanPipeline] Artifact detector findings persisted projectId={} taskId={} count={} scanElapsedMs={} persistElapsedMs={}",
                ctx.getProjectId(), ctx.getTaskId(), count,
                detectorElapsed, System.currentTimeMillis() - persistStart);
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
     * 对具备真实多跳调用链的附加 SQL 注入结果执行跨方法污点追踪，写入 hit。
     * 单节点 fallback 保留检测器内的单文件污点结论（通常为 true）。
     */
    private void applyArtifactTaintTracking(ScanExecutionContext ctx, List<VulnerabilityDTO> findings) {
        if (ctx == null || findings == null || findings.isEmpty()) {
            return;
        }
        List<Map<String, Object>> chainRows = new ArrayList<Map<String, Object>>();
        List<VulnerabilityDTO> multiHopFindings = new ArrayList<VulnerabilityDTO>();
        for (VulnerabilityDTO dto : findings) {
            Map<String, Object> row = parseCallGraphAsHashMap(dto != null ? dto.getCallGraph() : null);
            if (row == null || !isMultiHopCallGraph(row)) {
                continue;
            }
            chainRows.add(row);
            multiHopFindings.add(dto);
        }
        if (chainRows.isEmpty()) {
            log.info("[ScanPipeline] 附加 SQL 注入无多跳调用链，跳过跨方法污点追踪 projectId={} taskId={} findings={}",
                    ctx.getProjectId(), ctx.getTaskId(), findings.size());
            return;
        }

        Map<Long, List<Map<String, Object>>> resultMap = new HashMap<Long, List<Map<String, Object>>>();
        resultMap.put(ARTIFACT_SQL_TAINT_RULE_ID, chainRows);
        try {
            long taintStart = System.currentTimeMillis();
            Map<String, Boolean> taintHitMap = taintTrackingCoordinator.parse(ctx.projectIdAsInt(), resultMap);
            int applied = 0;
            for (int i = 0; i < multiHopFindings.size(); i++) {
                VulnerabilityDTO dto = multiHopFindings.get(i);
                Map<String, Object> row = chainRows.get(i);
                Boolean tracked = lookupTaintHit(taintHitMap, row);
                if (tracked == null) {
                    // 跨方法引擎未产出该链结果时，保留检测器内单文件污点结论
                    continue;
                }
                dto.setHit(tracked);
                applied++;
            }
            log.info("[ScanPipeline] 附加 SQL 注入污点追踪完成 projectId={} taskId={} chains={} applied={} elapsedMs={}",
                    ctx.getProjectId(), ctx.getTaskId(), chainRows.size(), applied,
                    System.currentTimeMillis() - taintStart);
        } catch (Exception e) {
            log.warn("[ScanPipeline] 附加 SQL 注入污点追踪失败，保留检测器内结论 projectId={} taskId={} msg={}",
                    ctx.getProjectId(), ctx.getTaskId(), e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private static boolean isMultiHopCallGraph(Map<String, Object> row) {
        Object relationship = row.get("relationship");
        return relationship instanceof String && ((String) relationship).contains("->");
    }

    private static Boolean lookupTaintHit(Map<String, Boolean> taintHitMap, Map<String, Object> row) {
        if (taintHitMap == null || taintHitMap.isEmpty() || row == null) {
            return null;
        }
        String vulnKey = buildTaintVulnKey(row);
        if (StringUtils.hasText(vulnKey) && taintHitMap.containsKey(vulnKey)) {
            return taintHitMap.get(vulnKey);
        }
        // 兼容引擎侧 className/name/line 空值或类型差异导致的键不一致
        for (Map.Entry<String, Boolean> entry : taintHitMap.entrySet()) {
            if (entry.getKey() != null && entry.getKey().contains("null")) {
                continue;
            }
            if (vulnKey != null && vulnKey.equals(entry.getKey())) {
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

    private int runArtifactDetectorWithTimeout(ScanExecutionContext ctx,
                                               Path artifactPath,
                                               IncrementalScanPlan incrementalPlan,
                                               List<VulnerabilityDTO> findings) throws IOException {
        final int timeoutSeconds = normalizeArtifactDetectorStageTimeoutSeconds();
        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "artifact-detector-task-" + ctx.getTaskId());
            thread.setDaemon(true);
            return thread;
        });
        Future<Integer> future = executor.submit(() ->
                artifactSimpleDetectorScanService.scanAndCollect(ctx, artifactPath, incrementalPlan, findings));
        try {
            return future.get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException timeout) {
            future.cancel(true);
            log.warn("[ScanPipeline] Artifact detector timeout projectId={} taskId={} timeoutSeconds={} partialFindings={}",
                    ctx.getProjectId(), ctx.getTaskId(), timeoutSeconds, findings.size());
            return findings.size();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("附加 SQL 注入扫描被中断", interrupted);
        } catch (java.util.concurrent.ExecutionException execution) {
            Throwable cause = execution.getCause();
            if (cause instanceof IOException) {
                throw (IOException) cause;
            }
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new IOException("附加 SQL 注入扫描失败: " + (cause != null ? cause.getMessage() : execution.getMessage()), cause);
        } finally {
            executor.shutdownNow();
        }
    }

    private int normalizeArtifactDetectorStageTimeoutSeconds() {
        if (artifactDetectorStageTimeoutSeconds < 30) {
            return 30;
        }
        return Math.min(artifactDetectorStageTimeoutSeconds, 1800);
    }
}
