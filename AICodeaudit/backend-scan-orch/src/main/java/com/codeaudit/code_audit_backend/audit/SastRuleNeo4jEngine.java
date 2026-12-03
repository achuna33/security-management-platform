package com.codeaudit.code_audit_backend.audit;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taint.ConfidenceDistributionMonitor;
import com.codeaudit.code_audit_backend.audit.cpg.taint.PrivateMethodReachabilityProver;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.FindingVerdictGate;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.utils.ProgressManager;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.model.Project;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * SAST规则Neo4j查询引擎
 * 用于通过SAST中的规则向Neo4j中进行查询
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class SastRuleNeo4jEngine {

    private final SastRuleService sastRuleService;
    private final ProjectService projectService;
    private final VulnerabilityService vulnerabilityService;
    private final TaintTrackingCoordinator taintTrackingCoordinator;
    private final CPGParserEngine cpgParserEngine;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectComponentRepository projectComponentRepository;
    private final SastCallChainQueryService sastCallChainQueryService;
    private final SastScanProperties sastScanProperties;
    private final IncrementalSastFilter incrementalSastFilter;
    private final ScanStageExecutorService scanStageExecutorService;
    private final SastRuleSchemaValidator sastRuleSchemaValidator;
    private final FindingEvidencePersistenceService findingEvidencePersistenceService;
    private final TaintResumeStore taintResumeStore;
    private final com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService
            aiConclusionBackupService;

    public boolean checkVulnerabilitiesByProjectId(Long projectId) {
        return vulnerabilityService.existsByProjectId(projectId)
                || componentVulnerabilityRepository.countByProject_Id(projectId) > 0
                || projectComponentRepository.countByProject_Id(projectId) > 0;
    }

    public void deleteVulnerabilitiesByProjectId(Long projectId) {
        vulnerabilityService.deleteByProjectId(projectId);
    }

    /**
     * 引擎隔离的全量删除（多引擎 fan-out 竞态修复）：扫描流水线全量分支应使用本方法，
     * 仅删本引擎同族任务行 + 无任务归属历史行；整项目删除保留给管理端显式清空入口。
     */
    public void deleteVulnerabilitiesByProjectIdAndEngine(Long projectId, String engine) {
        vulnerabilityService.deleteByProjectIdAndEngineScope(projectId, engine);
    }

    public void prepareProjectRescan(Long projectId) {
        log.info("准备覆盖扫描 projectId={}：清理 Neo4j 图数据", projectId);
        try {
            log.info("准备覆盖扫描 projectId={}：清理 Neo4j 图数据", projectId);
            cpgParserEngine.clearCPG(projectId);
        } catch (Exception e) {
            log.error("清理 Neo4j 图数据失败 projectId={}: {}", projectId, e.getMessage(), e);
            throw new IllegalStateException("清理 Neo4j 图数据失败: " + e.getMessage(), e);
        }
        ProgressManager.clearProgress(projectId);
        log.info("准备覆盖扫描 projectId={}：完成", projectId);
    }

    public Map<Long, List<Map<String, Object>>> executeForTask(ScanExecutionContext ctx) throws IOException {
        return executeForTask(ctx, null);
    }

    public Map<Long, List<Map<String, Object>>> executeForTask(ScanExecutionContext ctx,
                                                              com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan plan)
            throws IOException {
        return executeForTaskDetailed(ctx, plan).getRuleResults();
    }

    public SastRuleExecutionResult executeForTaskDetailed(ScanExecutionContext ctx,
                                                          IncrementalScanPlan plan) throws IOException {
        ScanProgressReporter reporter = ctx.getProgressReporter();
        if (reporter != null) {
            reporter.checkCancelled();
            reporter.update(48, ScanStage.SAST_SCAN, "执行内置 SAST 规则与污点追踪...");
        }
        SastRuleExecutionResult result = executeSastRulesQueryDetailed(
                ctx.projectIdAsInt(), ctx.getTaskId(), reporter, plan, ctx.getLanguage(),
                AnalysisRequest.fromScanContext(ctx, plan).getAnalysisRunId());
        if (reporter != null) {
            reporter.update(78, ScanStage.SAST_SCAN, "内置 SAST 扫描完成");
        }
        return result;
    }

    @Deprecated
    public Map<Long, List<Map<String, Object>>> executeSastRulesQuery(int projectId) throws IOException {
        return executeSastRulesQuery(projectId, null);
    }

    public Map<Long, List<Map<String, Object>>> executeSastRulesQuery(int projectId, Long auditTaskId) throws IOException {
        return executeSastRulesQuery(projectId, auditTaskId, null, null);
    }

    public Map<Long, List<Map<String, Object>>> executeSastRulesQuery(int projectId,
                                                                     Long auditTaskId,
                                                                     ScanProgressReporter reporter) throws IOException {
        return executeSastRulesQuery(projectId, auditTaskId, reporter, null);
    }

    public Map<Long, List<Map<String, Object>>> executeSastRulesQuery(int projectId,
                                                                     Long auditTaskId,
                                                                     ScanProgressReporter reporter,
                                                                     IncrementalScanPlan plan) throws IOException {
        Project project = projectService.getProjectEntityById((long) projectId);
        String projectLanguage = project != null ? project.getLanguage() : null;
        return executeSastRulesQueryDetailed(projectId, auditTaskId, reporter, plan, projectLanguage)
                .getRuleResults();
    }

    private SastRuleExecutionResult executeSastRulesQueryDetailed(int projectId,
                                                                  Long auditTaskId,
                                                                  ScanProgressReporter reporter,
                                                                  IncrementalScanPlan plan,
                                                                  String projectLanguage) throws IOException {
        return executeSastRulesQueryDetailed(projectId, auditTaskId, reporter, plan, projectLanguage,
                "legacy:" + projectId + ":" + (auditTaskId != null ? auditTaskId : "manual"));
    }

    private SastRuleExecutionResult executeSastRulesQueryDetailed(int projectId,
                                                                  Long auditTaskId,
                                                                  ScanProgressReporter reporter,
                                                                  IncrementalScanPlan plan,
                                                                  String projectLanguage,
                                                                  String analysisRunId) throws IOException {
        String normalizedLanguage = LanguageCodes.normalize(projectLanguage);
        List<SastRule> enabledRules = sastRuleService.getEnabledRulesForLanguage(normalizedLanguage);
        log.info("[SAST] 开始规则查询 projectId={} auditTaskId={} projectLanguage={} enabledRules={} ruleParallelism={}",
                projectId, auditTaskId, normalizedLanguage, enabledRules != null ? enabledRules.size() : 0,
                sastScanProperties.resolvedRuleParallelism());
        if (enabledRules == null || enabledRules.isEmpty()) {
            log.warn("[SAST] 无启用的 SAST 规则，跳过 Neo4j 查询与污点追踪 projectId={}", projectId);
            return SastRuleExecutionResult.of(normalizedLanguage, enabledRules, 0,
                    new HashMap<Long, List<Map<String, Object>>>());
        }

        if (reporter != null) {
            reporter.checkCancelled();
        }
        long rulesStart = System.currentTimeMillis();
        RuleExecutionState executionState = new RuleExecutionState();
        Map<Long, List<Map<String, Object>>> resultMap = executeRulesParallel(
                projectId, enabledRules, reporter, executionState);
        if (plan != null && plan.isIncremental()) {
            resultMap = incrementalSastFilter.filterByImpact(resultMap, plan);
        }
        int candidateCount = countCandidates(resultMap);
        log.info("[SAST] 规则查询完成 projectId={} matchedRuleGroups={} candidateChains={} elapsedMs={}",
                projectId, resultMap.size(), candidateCount, System.currentTimeMillis() - rulesStart);

        if (resultMap.isEmpty()) {
            log.info("[SAST] 所有规则均未命中调用链，跳过污点追踪 projectId={}", projectId);
            return SastRuleExecutionResult.detailed(
                    normalizedLanguage,
                    enabledRules,
                    executionState.executedRuleCount.get(),
                    resultMap,
                    0,
                    executionState.failedRuleCount.get(),
                    executionState.timedOutStageCount.get(),
                    0,
                    0,
                    executionState.truncatedResultCount.get(),
                    executionState.warningsSnapshot(),
                    executionState.coverageMetrics());
        }

        if (reporter != null) {
            reporter.checkCancelled();
            reporter.update(65, ScanStage.SAST_SCAN, "SAST 规则完成，开始污点追踪...");
        }
        long taintStart = System.currentTimeMillis();
        TaintTrackingReport taintReport;
        Map<String, Boolean> taintHitMap;
        int taintTrackingFailureCount = 0;
        String taintFailureReason = null;
        try {
            // P0/TODO-147：污点段链级心跳（按 ≥1% 步进节流，65→71；72 由完成点落位）
            taintReport = taintTrackingCoordinator.parseDetailed(projectId, resultMap,
                    taintProgressListener(reporter));
            if (taintReport == null) {
                // Keep test integrations and older coordinator implementations compatible.
                Map<String, Boolean> legacy = taintTrackingCoordinator.parse(projectId, resultMap);
                taintReport = TaintTrackingReport.fromLegacy(legacy);
            }
            taintHitMap = taintReport.getLegacyVerdicts();
            taintFailureReason = taintReport.getGlobalDegradationReason();
            if (taintFailureReason != null && !taintFailureReason.trim().isEmpty()) {
                taintTrackingFailureCount = 1;
                executionState.addWarning(AnalysisWarning.builder()
                        .code("TAINT_TRACKING_DEGRADED")
                        .message("污点追踪降级，已保留调用图候选: " + taintFailureReason)
                        .stage(ScanStage.SAST_SCAN.name())
                        .severity("ERROR")
                        .count(1)
                        .build());
            }
            if (taintReport.getPrunedCount() > 0) {
                executionState.addWarning(AnalysisWarning.builder()
                        .code("SAST_FAKE_CHAIN_PRUNED")
                        .message("假链剪枝（末跳方法体保守门）裁掉 " + taintReport.getPrunedCount()
                                + " 条链的 finding，开关 audit.taint-tracking.fake-chain-pruning-enabled")
                        .stage(ScanStage.SAST_SCAN.name())
                        .severity("INFO")
                        .count(taintReport.getPrunedCount())
                        .build());
            }
        } catch (Exception taintError) {
            taintTrackingFailureCount = 1;
            taintFailureReason = "污点追踪失败: " + safeMessage(taintError);
            taintReport = TaintTrackingReport.degraded(taintFailureReason);
            taintHitMap = Collections.emptyMap();
            executionState.addWarning(AnalysisWarning.builder()
                    .code("TAINT_TRACKING_FAILED")
                    .message("污点追踪失败，已保留调用图候选: " + safeMessage(taintError))
                    .stage(ScanStage.SAST_SCAN.name())
                    .severity("ERROR")
                    .count(1)
                    .build());
            log.error("[SAST] 污点追踪失败 projectId={}: {}", projectId, taintError.getMessage(), taintError);
        }
        long taintHitCount = countTaintHits(taintHitMap);
        log.info("[SAST] 污点追踪完成 projectId={} trackedKeys={} hitCount={} elapsedMs={}",
                projectId, taintHitMap.size(), taintHitCount, System.currentTimeMillis() - taintStart);

        if (reporter != null) {
            reporter.checkCancelled();
            reporter.update(72, ScanStage.SAST_SCAN, "污点追踪完成，写入漏洞记录...");
        }
        long persistStart = System.currentTimeMillis();
        PersistenceSummary persistence = saveScanResultToDatabase(
                resultMap, projectId, taintReport, auditTaskId, analysisRunId,
                taintFailureReason, executionState, reporter);
        log.info("[SAST] 漏洞落库完成 projectId={} persisted={} precisionFiltered={} prunedFakeChains={} reachabilityProven={} sourceExempted={} failed={} elapsedMs={}",
                projectId, persistence.persistedCount, persistence.precisionFilteredCount,
                persistence.prunedFakeChainCount, persistence.reachabilityProvenCount,
                persistence.sourceExemptedCount,
                persistence.failureCount, System.currentTimeMillis() - persistStart);
        return SastRuleExecutionResult.detailed(
                normalizedLanguage,
                enabledRules,
                executionState.executedRuleCount.get(),
                resultMap,
                persistence.persistedCount,
                executionState.failedRuleCount.get(),
                executionState.timedOutStageCount.get(),
                taintTrackingFailureCount,
                persistence.failureCount,
                executionState.truncatedResultCount.get(),
                executionState.warningsSnapshot(),
                persistence.findings,
                persistence.persistedEvidenceCount,
                persistence.deduplicatedFindingCount,
                executionState.coverageMetrics());
    }

    private static int countCandidates(Map<Long, List<Map<String, Object>>> resultMap) {
        int total = 0;
        for (List<Map<String, Object>> list : resultMap.values()) {
            if (list != null) {
                total += list.size();
            }
        }
        return total;
    }

    private static long countTaintHits(Map<String, Boolean> taintHitMap) {
        if (taintHitMap == null || taintHitMap.isEmpty()) {
            return 0L;
        }
        long hits = 0L;
        for (Boolean hit : taintHitMap.values()) {
            if (Boolean.TRUE.equals(hit)) {
                hits++;
            }
        }
        return hits;
    }

    private Map<Long, List<Map<String, Object>>> executeRulesParallel(int projectId,
                                                                     List<SastRule> enabledRules,
                                                                     ScanProgressReporter reporter,
                                                                     RuleExecutionState executionState) {
        if (enabledRules == null || enabledRules.isEmpty()) {
            return new HashMap<Long, List<Map<String, Object>>>();
        }

        final int totalRules = enabledRules.size();
        final AtomicInteger completedRules = new AtomicInteger(0);

        Runnable onRuleDone = new Runnable() {
            @Override
            public void run() {
                if (reporter == null || totalRules <= 0) {
                    return;
                }
                int done = completedRules.incrementAndGet();
                int pct = 48 + (int) Math.round(done * 17.0 / totalRules);
                reporter.update(Math.min(pct, 65), ScanStage.SAST_SCAN,
                        "SAST 规则 " + done + "/" + totalRules);
            }
        };

        int parallelism = sastScanProperties.resolvedRuleParallelism();
        if (parallelism <= 1 || enabledRules.size() == 1) {
            Map<Long, List<Map<String, Object>>> sequential = new HashMap<Long, List<Map<String, Object>>>();
            for (SastRule rule : enabledRules) {
                if (reporter != null) {
                    reporter.checkCancelled();
                }
                collectRuleResult(projectId, rule, sequential, executionState);
                onRuleDone.run();
            }
            return sequential;
        }

        Map<Long, List<Map<String, Object>>> resultMap = new ConcurrentHashMap<Long, List<Map<String, Object>>>();
        List<Runnable> tasks = new ArrayList<Runnable>();
        for (final SastRule rule : enabledRules) {
            tasks.add(MdcUtils.wrap(new Runnable() {
                @Override
                public void run() {
                    try {
                        if (reporter != null) {
                            reporter.checkCancelled();
                        }
                        collectRuleResult(projectId, rule, resultMap, executionState);
                    } finally {
                        onRuleDone.run();
                    }
                }
            }));
        }
        try {
            if (!scanStageExecutorService.invokeAll(
                    ScanStageExecutorService.Stage.SAST_RULE,
                    tasks,
                    parallelism,
                    3600,
                    TimeUnit.SECONDS)) {
                log.warn("SAST 规则并行查询超时 projectId={}", projectId);
                executionState.recordTimeout(enabledRules.size());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("SAST 规则执行被中断", e);
        }
        return new HashMap<Long, List<Map<String, Object>>>(resultMap);
    }

    private void collectRuleResult(int projectId,
                                   SastRule rule,
                                   Map<Long, List<Map<String, Object>>> resultMap,
                                   RuleExecutionState executionState) {
        if (rule == null) {
            return;
        }
        executionState.executedRuleCount.incrementAndGet();
        long start = System.currentTimeMillis();
        try {
            SastCallChainQueryResult queryResult = executeRuleQuery(rule, projectId);
            List<Map<String, Object>> results = new ArrayList<Map<String, Object>>();
            String resolvedSinkPattern = sastRuleSchemaValidator.resolveMethodSinkPattern(rule);
            String sanitizerPattern = rule.getSanitizerPattern();
            for (Map<String, Object> rawResult : queryResult.getRows()) {
                Map<String, Object> result = rawResult != null
                        ? new HashMap<String, Object>(rawResult)
                        : new HashMap<String, Object>();
                result.put("sinkPattern", resolvedSinkPattern);
                result.put("sanitizerPattern", sanitizerPattern != null ? sanitizerPattern : "");
                results.add(result);
            }
            executionState.recordCoverage(queryResult);
            if (queryResult.isTruncated()) {
                executionState.recordTruncation(rule, queryResult);
            }
            long elapsed = System.currentTimeMillis() - start;
            if (!results.isEmpty()) {
                resultMap.put(rule.getId(), results);
                log.info("[SAST] 规则命中 projectId={} ruleId={} ruleName={} chains={} elapsedMs={}",
                        projectId, rule.getId(), rule.getRuleName(), results.size(), elapsed);
            } else {
                log.info("[SAST] 规则未命中 projectId={} ruleId={} ruleName={} methodSinkPattern={} elapsedMs={}",
                        projectId, rule.getId(), rule.getRuleName(),
                        sastRuleSchemaValidator.resolveMethodSinkPattern(rule), elapsed);
            }
        } catch (Exception e) {
            String ruleLabel = rule.getRuleName() != null ? rule.getRuleName() : "(null)";
            executionState.recordRuleFailure(rule, e);
            log.error("[SAST] 规则执行失败 projectId={} ruleId={} ruleName={}: {}",
                    projectId, rule.getId(), ruleLabel, e.getMessage(), e);
        }
    }

    /** P0/TODO-147：污点段链级心跳监听器——按 ≥1% 步进节流（65→71），线程安全。 */
    private static com.codeaudit.code_audit_backend.audit.cpg.taint.TaintChainParallelExecutor.ChainProgressListener
            taintProgressListener(final ScanProgressReporter reporter) {
        if (reporter == null) {
            return null;
        }
        return new com.codeaudit.code_audit_backend.audit.cpg.taint.TaintChainParallelExecutor.ChainProgressListener() {
            private final AtomicInteger lastReportedPercent = new AtomicInteger(65);

            @Override
            public void onChainDone(int done, int total) {
                if (total <= 0) {
                    return;
                }
                int percent = 65 + (int) Math.round(7.0 * done / total);
                if (percent > 71) {
                    percent = 71;
                }
                int previous = lastReportedPercent.get();
                if (percent > previous && lastReportedPercent.compareAndSet(previous, percent)) {
                    reporter.update(percent, ScanStage.SAST_SCAN,
                            "污点追踪 " + done + "/" + total + " 链（" + Math.min(99, percent * 100 / 71) + "%）");
                }
            }
        };
    }

    private PersistenceSummary saveScanResultToDatabase(Map<Long, List<Map<String, Object>>> resultMap,
                                                        int projectId,
                                                        TaintTrackingReport taintReport,
                                                        Long auditTaskId,
                                                        String analysisRunId,
                                                        String taintFailureReason,
                                                        RuleExecutionState executionState) {
        return saveScanResultToDatabase(resultMap, projectId, taintReport, auditTaskId, analysisRunId,
                taintFailureReason, executionState, null);
    }

    private PersistenceSummary saveScanResultToDatabase(Map<Long, List<Map<String, Object>>> resultMap,
                                                        int projectId,
                                                        TaintTrackingReport taintReport,
                                                        Long auditTaskId,
                                                        String analysisRunId,
                                                        String taintFailureReason,
                                                        RuleExecutionState executionState,
                                                        ScanProgressReporter reporter) {
        Project project = projectService.getProjectEntityById((long) projectId);
        if (project == null) {
            throw new IllegalStateException("Project not found with ID: " + projectId);
        }
        PersistenceSummary summary = new PersistenceSummary(executionState);
        // P0/TODO-147：落库段心跳（72→77，按处理条数节流）——大项目证据落库可达数十分钟，
        // 此前该段零上报造成前端"卡在 72%"的假死观感（任务 359 实测 17 分钟无进度）
        final int totalCandidates = countCandidates(resultMap);
        final AtomicInteger processedCandidates = new AtomicInteger(0);
        // T1/TODO-148：AI 结论回填索引一次构建——落库循环内逐 finding 零回填 SELECT
        final com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService.RestoreIndex
                restoreIndex = aiConclusionBackupService.buildRestoreIndex(Long.valueOf(projectId));

        for (Long ruleId : resultMap.keySet()) {
            SastRule rule = sastRuleService.getRuleById(ruleId);
            List<Map<String, Object>> vulList = resultMap.get(ruleId);
            if (vulList == null) {
                continue;
            }
            if (rule == null) {
                summary.recordFailures("SAST_RULE_NOT_FOUND", ruleId,
                        "规则结果无法落库：规则不存在", vulList.size());
                log.warn("SastRule not found for ruleId={}, skip saving hits.", ruleId);
                continue;
            }

            for (Map<String, Object> vul : vulList) {
                int done = processedCandidates.incrementAndGet();
                if (reporter != null && (done % 200 == 0 || done == totalCandidates)) {
                    int percent = 72 + (int) Math.round(5.0 * done / Math.max(1, totalCandidates));
                    reporter.update(Math.min(percent, 77), ScanStage.SAST_SCAN,
                            "写入漏洞与链证据 " + done + "/" + totalCandidates);
                }
                if (vul == null) {
                    summary.recordFailure("SAST_FINDING_INVALID", ruleId, "规则结果为空，无法落库");
                    continue;
                }
                try {
                    List<String> vulnKeys = DefaultEngineFindingFactory.legacyTaintLookupKeys(vul);
                    // P1/TODO-147：整 finding 被假链剪枝裁掉（该键全部链 PRUNABLE）——跳过落库
                    if (taintReport != null && taintReport.isPruned(ruleId, vulnKeys)) {
                        summary.prunedFakeChainCount++;
                        continue;
                    }
                    // G3+G5（2026-11-04 复核批量排查）：测试源码 / 代码生成模板不落漏洞单——
                    // nacos src/test SSRF 与 jeecg ${entityName}Mapper.xml 生成模板两族复核全为误报
                    Object fileRaw = vul.get("file");
                    String exemptReason = fileRaw instanceof String
                            ? com.codeaudit.code_audit_backend.analysis.ScanSourceExemptionPolicy
                                    .exemptionReason((String) fileRaw, (String) fileRaw)
                            : null;
                    if (exemptReason != null) {
                        summary.sourceExemptedCount++;
                        continue;
                    }
                    FindingVerdict verdict = taintReport != null
                            ? taintReport.lookupVerdict(ruleId, vulnKeys) : null;
                    String findingDegradationReason = taintReport != null
                            ? taintReport.lookupReason(ruleId, vulnKeys) : null;
                    Double taintConfidence = taintReport != null
                            ? taintReport.lookupConfidence(ruleId, vulnKeys) : null;
                    TaintConfidencePolicy.ScoreBreakdown scoreBreakdown = taintReport != null
                            ? taintReport.lookupScoreBreakdown(ruleId, vulnKeys) : null;
                    String sinkPattern = sastRuleSchemaValidator.resolveMethodSinkPattern(rule);
                    UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                            Long.valueOf(projectId),
                            auditTaskId,
                            AnalysisEngineCodes.INTERNAL_FAST,
                            taintAlgorithmVersion(),
                            rule,
                            sinkPattern,
                            vul,
                            verdict,
                            findingDegradationReason != null ? findingDegradationReason : taintFailureReason,
                            executionState.isRuleTruncated(ruleId),
                            taintConfidence,
                            scoreBreakdown);
                    // 逐链污点轨迹：同一 sink 多路径时随证据落库，供前端逐路径展示断点/断因
                    if (taintReport != null) {
                        java.util.List<java.util.Map<String, Object>> chainSnapshots =
                                taintReport.lookupChainSnapshots(ruleId, vulnKeys);
                        if (!chainSnapshots.isEmpty()) {
                            finding.setChains(chainSnapshots);
                        }
                    }
                    // TODO-194：可达性证明终局——根方法四事实证明成立时改判 NOT_REACHABLE
                    // （evidence-only：不落漏洞单、不进 AI 审计），证明随 evidence envelope 落库
                    if (taintReport != null
                            && PrivateMethodReachabilityProver.applyFindingOverride(
                                    finding, taintReport.lookupReachabilityProof(ruleId, vulnKeys))) {
                        summary.reachabilityProvenCount++;
                    }
                    if (!summary.recordFinding(finding)) {
                        continue;
                    }

                    // 全引擎统一落库闸门：负判定（SANITIZED/NOT_REACHABLE/INCONCLUSIVE）只落证据，
                    // SQL 注入非 PROVEN 只落证据——与 csharp/php/go 对齐，消除历史口径分裂
                    //（旧逻辑仅 SQLi 拦截非 PROVEN，其他规则负判定照落 status=open 误报）
                    boolean persistVulnerability = FindingVerdictGate.shouldPersistVulnerability(
                            finding.getProofStatus(), isSqlInjectionRule(rule));
                    if (!persistVulnerability) {
                        summary.precisionFilteredCount++;
                    }
                    String vulnerabilityRelations = JSONObject.toJSONString(vul);
                    findingEvidencePersistenceService.persist(
                            analysisRunId, finding, vulnerabilityRelations, persistVulnerability, restoreIndex);
                    summary.persistedEvidenceCount++;
                    if (persistVulnerability) {
                        summary.persistedCount++;
                    }
                } catch (Exception persistenceError) {
                    summary.recordFailure("SAST_FINDING_PERSIST_FAILED", ruleId,
                            "漏洞落库失败: " + safeMessage(persistenceError));
                    log.error("SAST finding persistence failed projectId={} ruleId={}: {}",
                            projectId, ruleId, persistenceError.getMessage(), persistenceError);
                }
            }
        }
        summary.finishWarnings();
        return summary;
    }

    SastCallChainQueryResult executeRuleQuery(SastRule rule, int projectId) {
        if (rule == null) {
            return new SastCallChainQueryResult(
                    Collections.<Map<String, Object>>emptyList(), false, 0L, 0, 0, 1, 1, 1);
        }
        String sinkPattern = sastRuleSchemaValidator.resolveMethodSinkPattern(rule);
        TaintQueryResumeCursor resumeFrom = taintResumeStore.load(projectId, sinkPattern);
        SastCallChainQueryResult result = sastCallChainQueryService.queryCallChainsDetailed(
                projectId, sinkPattern, rule.getCallChainLimit(), resumeFrom);
        taintResumeStore.save(projectId, sinkPattern, result == null ? null : result.getResumeCursor());
        return result;
    }

    private static boolean isSqlInjectionRule(SastRule rule) {
        if (rule == null) {
            return false;
        }
        String type = rule.getRuleType() == null
                ? ""
                : rule.getRuleType().trim().replace('-', '_').toUpperCase(Locale.ROOT);
        if ("SQL_INJECTION".equals(type) || "SQLI".equals(type)) {
            return true;
        }
        String name = rule.getRuleName() == null ? "" : rule.getRuleName().toLowerCase(Locale.ROOT);
        return name.contains("sql") && ("INJECTION".equals(type)
                || name.contains("注入") || name.contains("injection"));
    }

    private static String safeMessage(Throwable error) {
        if (error == null || error.getMessage() == null || error.getMessage().trim().isEmpty()) {
            return error != null ? error.getClass().getSimpleName() : "unknown error";
        }
        return error.getMessage();
    }

    static String truncationWarningCode(SastCallChainQueryResult result) {
        return result != null && result.isTimeoutTruncated()
                ? "TAINT_QUERY_TIMEOUT"
                : "TAINT_QUERY_TRUNCATED";
    }

    static String truncationWarningMessage(SastCallChainQueryResult result, int unread) {
        if (result != null && result.isTimeoutTruncated()) {
            return "调用链查询时间预算耗尽，仍有 " + unread + " 项 Sink/路径未分析";
        }
        return "调用链查询触发数量或深度上限，仍有 " + unread + " 项 Sink/路径未分析";
    }

    public static String taintAlgorithmVersion() {
        // 2026-09 引擎整合：V1 已删除，V2 为唯一污点引擎，算法版本不再按配置切换。
        // 2026-09-05 整改（v2.1）：断因感知 verdict（引擎局限断链 INCONCLUSIVE）、
        // sink 命中非 PROVEN 封顶 0.9、静态兜底刻度统一——污点判定/可信度语义变化，
        // 供 ScanScopeVersionService 并入分析模型版本：增量/identical-replay 基线自动失效，
        // 避免克隆旧的 proofStatus/confidenceScore。
        // 2026-11-27（v2.2）：链查询对框架模型合成入口节点不可见，引擎与落库侧剥离合成链首——
        // 此前被合成节点顶掉链首的候选整条 INCONCLUSIVE（靶场项目 239 漏报），不升版本的话
        // 同制品重扫会原样回放旧的漏报结果。
        return "neo4j-callgraph+taint-v2.2";
    }

    private static final class RuleExecutionState {
        private final AtomicInteger executedRuleCount = new AtomicInteger(0);
        private final AtomicInteger failedRuleCount = new AtomicInteger(0);
        private final AtomicInteger timedOutStageCount = new AtomicInteger(0);
        private final AtomicInteger truncatedResultCount = new AtomicInteger(0);
        private final AtomicInteger analyzedSinkCount = new AtomicInteger(0);
        private final AtomicInteger unanalyzedSinkCount = new AtomicInteger(0);
        private final AtomicInteger analyzedPathCount = new AtomicInteger(0);
        private final AtomicInteger unanalyzedPathCount = new AtomicInteger(0);
        private final Set<Long> truncatedRuleIds = Collections.synchronizedSet(new HashSet<Long>());
        private final List<AnalysisWarning> warnings = Collections.synchronizedList(
                new ArrayList<AnalysisWarning>());

        private void recordRuleFailure(SastRule rule, Exception error) {
            failedRuleCount.incrementAndGet();
            boolean timeout = isTimeout(error);
            if (timeout) {
                timedOutStageCount.incrementAndGet();
            }
            addWarning(AnalysisWarning.builder()
                    .code(timeout ? "SAST_RULE_QUERY_TIMEOUT" : "SAST_RULE_EXECUTION_FAILED")
                    .message("规则执行失败: " + safeMessage(error))
                    .stage(ScanStage.SAST_SCAN.name())
                    .severity("ERROR")
                    .ruleId(rule != null ? rule.getId() : null)
                    .count(1)
                    .build());
        }

        private void recordTimeout(int selectedRuleCount) {
            timedOutStageCount.incrementAndGet();
            addWarning(AnalysisWarning.builder()
                    .code("SAST_RULE_STAGE_TIMEOUT")
                    .message("规则执行阶段超时，部分规则结果可能缺失")
                    .stage(ScanStage.SAST_SCAN.name())
                    .severity("ERROR")
                    .count(Math.max(1, selectedRuleCount - executedRuleCount.get()))
                    .build());
        }

        private void recordCoverage(SastCallChainQueryResult result) {
            if (result == null) {
                return;
            }
            analyzedSinkCount.addAndGet(result.getAnalyzedSinkCount());
            unanalyzedSinkCount.addAndGet(result.getUnanalyzedSinkCount());
            analyzedPathCount.addAndGet(result.getAnalyzedPathCount());
            unanalyzedPathCount.addAndGet(result.getUnanalyzedPathCount());
        }

        private Map<String, Object> coverageMetrics() {
            Map<String, Object> coverage = new LinkedHashMap<String, Object>();
            coverage.put("analyzedSinkCount", analyzedSinkCount.get());
            coverage.put("unanalyzedSinkCount", unanalyzedSinkCount.get());
            coverage.put("analyzedPathCount", analyzedPathCount.get());
            coverage.put("unanalyzedPathCount", unanalyzedPathCount.get());
            return coverage;
        }

        private void recordTruncation(SastRule rule, SastCallChainQueryResult result) {
            truncatedResultCount.incrementAndGet();
            if (rule != null && rule.getId() != null) {
                truncatedRuleIds.add(rule.getId());
            }
            Map<String, Object> details = new HashMap<String, Object>();
            details.put("matchingSinkCount", result.getMatchingSinkCount());
            details.put("rawPathCount", result.getRawPathCount());
            details.put("returnedPathCount", result.getReturnedPathCount());
            details.put("limit", result.getLimit());
            details.put("maxDepth", result.getMaxDepth());
            details.put("sinkScanLimit", result.getSinkScanLimit());
            details.put("analyzedSinkCount", result.getAnalyzedSinkCount());
            details.put("unanalyzedSinkCount", result.getUnanalyzedSinkCount());
            details.put("analyzedPathCount", result.getAnalyzedPathCount());
            details.put("unanalyzedPathCount", result.getUnanalyzedPathCount());
            details.put("timeoutTruncated", result.isTimeoutTruncated());
            if (result.getResumeCursor() != null) {
                details.put("resumeSinkSkip", result.getResumeCursor().getSinkSkip());
            }
            int unread = result.getUnanalyzedSinkCount() + result.getUnanalyzedPathCount();
            addWarning(AnalysisWarning.builder()
                    .code(truncationWarningCode(result))
                    .message(truncationWarningMessage(result, unread))
                    .stage(ScanStage.SAST_SCAN.name())
                    .severity("ERROR")
                    .ruleId(rule != null ? rule.getId() : null)
                    .count(Math.max(1, unread))
                    .details(details)
                    .build());
        }

        private void addWarning(AnalysisWarning warning) {
            if (warning != null) {
                warnings.add(warning);
            }
        }

        private List<AnalysisWarning> warningsSnapshot() {
            synchronized (warnings) {
                return new ArrayList<AnalysisWarning>(warnings);
            }
        }

        private boolean isRuleTruncated(Long ruleId) {
            return ruleId != null && truncatedRuleIds.contains(ruleId);
        }

        private static boolean isTimeout(Throwable error) {
            Throwable current = error;
            int depth = 0;
            while (current != null && depth < 10) {
                String className = current.getClass().getName().toLowerCase(java.util.Locale.ROOT);
                String message = current.getMessage() != null
                        ? current.getMessage().toLowerCase(java.util.Locale.ROOT)
                        : "";
                if (className.contains("timeout") || message.contains("timeout") || message.contains("超时")) {
                    return true;
                }
                current = current.getCause();
                depth++;
            }
            return false;
        }
    }

    private static final class PersistenceSummary {
        private static final int MAX_WARNING_SAMPLES = 20;

        private final RuleExecutionState executionState;
        private int persistedCount;
        private int persistedEvidenceCount;
        private int precisionFilteredCount;
        private int prunedFakeChainCount;
        /** TODO-194：可达性证明终局改写数（NOT_REACHABLE evidence-only，不进 AI 审计）。 */
        private int reachabilityProvenCount;
        /** G3+G5（2026-11-04）：测试源码/代码生成模板豁免数（不落漏洞单不进 AI 审计）。 */
        private int sourceExemptedCount;
        private int deduplicatedFindingCount;
        private int failureCount;
        private int warningSamples;
        private int sampledFailureCount;
        private final List<UnifiedFinding> findings = new ArrayList<UnifiedFinding>();
        private final Set<String> fingerprints = new HashSet<String>();
        private final ConfidenceDistributionMonitor confidenceMonitor = new ConfidenceDistributionMonitor();

        private PersistenceSummary(RuleExecutionState executionState) {
            this.executionState = executionState;
        }

        private void recordFailure(String code, Long ruleId, String message) {
            recordFailures(code, ruleId, message, 1);
        }

        private boolean recordFinding(UnifiedFinding finding) {
            if (finding == null || finding.getFindingKey() == null) {
                return false;
            }
            // 跨规则碰撞修复：指纹输入为 type+证据链，两条规则若 ruleType 相同且命中
            // 同一条链（如 MultipartFile-文件上传 与 任意文件写入检测 同命中 transferTo），
            // 指纹会完全一致；去重键必须包含 ruleCode，否则后一条规则的被静默吞掉。
            if (!fingerprints.add(finding.getRuleCode() + "|" + finding.getFindingKey())) {
                deduplicatedFindingCount++;
                return false;
            }
            findings.add(finding);
            confidenceMonitor.record(finding.getRuleCode(), finding.getConfidenceScore());
            return true;
        }

        private void recordFailures(String code, Long ruleId, String message, int count) {
            int normalizedCount = Math.max(1, count);
            failureCount += normalizedCount;
            if (warningSamples >= MAX_WARNING_SAMPLES) {
                return;
            }
            warningSamples++;
            sampledFailureCount += normalizedCount;
            executionState.addWarning(AnalysisWarning.builder()
                    .code(code)
                    .message(message)
                    .stage(ScanStage.PERSIST.name())
                    .severity("ERROR")
                    .ruleId(ruleId)
                    .count(normalizedCount)
                    .build());
        }

        private void finishWarnings() {
            logConfidenceDistribution();
            int omitted = failureCount - sampledFailureCount;
            if (omitted <= 0) {
                return;
            }
            executionState.addWarning(AnalysisWarning.builder()
                    .code("SAST_FINDING_PERSIST_FAILURES_OMITTED")
                    .message("其余漏洞落库失败已合并")
                    .stage(ScanStage.PERSIST.name())
                    .severity("ERROR")
                    .count(omitted)
                    .build());
        }

        /** P3 评分分布监控：按规则输出 confidence 分布，满分占比过高的规则打 WARN。 */
        private void logConfidenceDistribution() {
            for (String line : confidenceMonitor.buildReportLines()) {
                if (line.contains("[ALERT]")) {
                    log.warn("{}", line);
                } else {
                    log.info("{}", line);
                }
            }
        }
    }
}
