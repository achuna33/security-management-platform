package com.codeaudit.code_audit_backend.audit;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.utils.ProgressManager;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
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

    public boolean checkVulnerabilitiesByProjectId(Long projectId) {
        return vulnerabilityService.existsByProjectId(projectId)
                || componentVulnerabilityRepository.countByProject_Id(projectId) > 0
                || projectComponentRepository.countByProject_Id(projectId) > 0;
    }

    public void deleteVulnerabilitiesByProjectId(Long projectId) {
        vulnerabilityService.deleteByProjectId(projectId);
    }

    public void prepareProjectRescan(Long projectId) {
        log.info("准备覆盖扫描 projectId={}：清理 Neo4j 图数据（保留漏洞快照与运营台账）", projectId);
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
        ScanProgressReporter reporter = ctx.getProgressReporter();
        if (reporter != null) {
            reporter.update(48, ScanStage.SAST_SCAN, "执行内置 SAST 规则与污点追踪...");
        }
        Map<Long, List<Map<String, Object>>> result = executeSastRulesQuery(
                ctx.projectIdAsInt(), ctx.getTaskId(), reporter, plan);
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
        List<SastRule> enabledRules = sastRuleService.getEnabledRules();
        log.info("[SAST] 开始规则查询 projectId={} auditTaskId={} enabledRules={} ruleParallelism={}",
                projectId, auditTaskId, enabledRules != null ? enabledRules.size() : 0,
                sastScanProperties.resolvedRuleParallelism());
        if (enabledRules == null || enabledRules.isEmpty()) {
            log.warn("[SAST] 无启用的 SAST 规则，跳过 Neo4j 查询与污点追踪 projectId={}", projectId);
            return new HashMap<Long, List<Map<String, Object>>>();
        }

        long rulesStart = System.currentTimeMillis();
        Map<Long, List<Map<String, Object>>> resultMap = executeRulesParallel(projectId, enabledRules, reporter);
        if (plan != null && plan.isIncremental()) {
            resultMap = incrementalSastFilter.filterByImpact(resultMap, plan);
        }
        int candidateCount = countCandidates(resultMap);
        log.info("[SAST] 规则查询完成 projectId={} matchedRuleGroups={} candidateChains={} elapsedMs={}",
                projectId, resultMap.size(), candidateCount, System.currentTimeMillis() - rulesStart);

        if (resultMap.isEmpty()) {
            log.info("[SAST] 所有规则均未命中调用链，跳过污点追踪 projectId={}", projectId);
            return resultMap;
        }

        if (reporter != null) {
            reporter.update(65, ScanStage.SAST_SCAN, "SAST 规则完成，开始污点追踪...");
        }
        long taintStart = System.currentTimeMillis();
        Map<String, Boolean> taintHitMap = taintTrackingCoordinator.parse(projectId, resultMap);
        long taintHitCount = countTaintHits(taintHitMap);
        log.info("[SAST] 污点追踪完成 projectId={} trackedKeys={} hitCount={} elapsedMs={}",
                projectId, taintHitMap.size(), taintHitCount, System.currentTimeMillis() - taintStart);

        if (reporter != null) {
            reporter.update(72, ScanStage.SAST_SCAN, "污点追踪完成，写入漏洞记录...");
        }
        long persistStart = System.currentTimeMillis();
        saveScanResultToDatabase(resultMap, projectId, taintHitMap, auditTaskId);
        log.info("[SAST] 漏洞落库完成 projectId={} elapsedMs={}", projectId, System.currentTimeMillis() - persistStart);
        return resultMap;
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
                                                                     ScanProgressReporter reporter) {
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
                collectRuleResult(projectId, rule, sequential);
                onRuleDone.run();
            }
            return sequential;
        }

        Map<Long, List<Map<String, Object>>> resultMap = new ConcurrentHashMap<Long, List<Map<String, Object>>>();
        ExecutorService pool = Executors.newFixedThreadPool(parallelism);
        for (final SastRule rule : enabledRules) {
            pool.submit(MdcUtils.wrap(new Runnable() {
                @Override
                public void run() {
                    try {
                        collectRuleResult(projectId, rule, resultMap);
                    } finally {
                        onRuleDone.run();
                    }
                }
            }));
        }
        pool.shutdown();
        try {
            if (!pool.awaitTermination(3600, TimeUnit.SECONDS)) {
                log.warn("SAST 规则并行查询超时 projectId={}", projectId);
                pool.shutdownNow();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            pool.shutdownNow();
        }
        return new HashMap<Long, List<Map<String, Object>>>(resultMap);
    }

    private void collectRuleResult(int projectId, SastRule rule, Map<Long, List<Map<String, Object>>> resultMap) {
        if (rule == null) {
            return;
        }
        long start = System.currentTimeMillis();
        try {
            List<Map<String, Object>> results = executeRuleQuery(rule, projectId);
            long elapsed = System.currentTimeMillis() - start;
            if (!results.isEmpty()) {
                resultMap.put(rule.getId(), results);
                log.info("[SAST] 规则命中 projectId={} ruleId={} ruleName={} chains={} elapsedMs={}",
                        projectId, rule.getId(), rule.getRuleName(), results.size(), elapsed);
            } else {
                log.info("[SAST] 规则未命中 projectId={} ruleId={} ruleName={} pattern={} elapsedMs={}",
                        projectId, rule.getId(), rule.getRuleName(), rule.getPattern(), elapsed);
            }
        } catch (Exception e) {
            String ruleLabel = rule.getRuleName() != null ? rule.getRuleName() : "(null)";
            log.error("[SAST] 规则执行失败 projectId={} ruleId={} ruleName={}: {}",
                    projectId, rule.getId(), ruleLabel, e.getMessage(), e);
        }
    }

    private void saveScanResultToDatabase(Map<Long, List<Map<String, Object>>> resultMap,
                                          int projectId,
                                          Map<String, Boolean> taintHitMap,
                                          Long auditTaskId) {
        try {
            Project project = projectService.getProjectEntityById((long) projectId);
            if (project == null) {
                log.error("Project not found with ID: {}", projectId);
                return;
            }

            for (Long ruleId : resultMap.keySet()) {
                SastRule rule = sastRuleService.getRuleById(ruleId);
                if (rule == null) {
                    log.warn("SastRule not found for ruleId={}, skip saving hits.", ruleId);
                    continue;
                }
                List<Map<String, Object>> vulList = resultMap.get(ruleId);
                if (vulList == null) {
                    continue;
                }

                for (Map<String, Object> vul : vulList) {
                    if (vul == null) {
                        continue;
                    }
                    Object relObj = vul.get("relationship");
                    String firstVar = (relObj instanceof String && !((String) relObj).isEmpty())
                            ? ((String) relObj).split("->")[0] : "x";
                    Object xNode = vul.get(firstVar);
                    if (!(xNode instanceof Map)) {
                        log.warn("Skip vulnerability row: missing root node '{}' for ruleId={}", firstVar, ruleId);
                        continue;
                    }
                    Object propsObj = ((Map<?, ?>) xNode).get("properties");
                    if (!(propsObj instanceof Map)) {
                        log.warn("Skip vulnerability row: missing properties on root for ruleId={}", ruleId);
                        continue;
                    }
                    Map<?, ?> props = (Map<?, ?>) propsObj;
                    String file = props.get("className") != null ? String.valueOf(props.get("className")) : null;
                    String line = props.get("line") != null ? String.valueOf(props.get("line")) : null;
                    String methodName = props.get("name") != null ? String.valueOf(props.get("name")) : null;

                    String vulnKey = file + ":" + methodName + ":" + line;
                    Boolean hit = taintHitMap.getOrDefault(vulnKey, null);

                    String vulnerabilityRelations = JSONObject.toJSONString(vul);
                    VulnerabilityDTO vulnerabilityDTO = new VulnerabilityDTO();
                    vulnerabilityDTO.setCallGraph(vulnerabilityRelations);
                    vulnerabilityDTO.setProjectId((long) projectId);
                    vulnerabilityDTO.setType(rule.getRuleType());
                    vulnerabilityDTO.setSeverity(rule.getSeverity());
                    vulnerabilityDTO.setStatus("open");
                    vulnerabilityDTO.setDetectedTime(LocalDateTime.now());
                    vulnerabilityDTO.setDescription(rule.getRuleDescription());
                    vulnerabilityDTO.setRecommendation(rule.getRuleName());
                    vulnerabilityDTO.setSlink(rule.getPattern());
                    vulnerabilityDTO.setFile(file);
                    vulnerabilityDTO.setLine(line);
                    vulnerabilityDTO.setMethodName(methodName);
                    vulnerabilityDTO.setHit(hit);
                    vulnerabilityService.addVulnerabilityReturnId(vulnerabilityDTO, auditTaskId);
                }
            }
        } catch (Exception e) {
            log.error("Error saving scan result to database: {}", e.getMessage(), e);
        }
    }

    private List<Map<String, Object>> executeRuleQuery(SastRule rule, int projectId) {
        if (rule == null) {
            return new ArrayList<Map<String, Object>>();
        }
        String sinkPattern = SastCallChainQueryService.normalizeSinkPattern(rule.getPattern());
        return sastCallChainQueryService.queryCallChains(projectId, sinkPattern, rule.getCallChainLimit());
    }
}
