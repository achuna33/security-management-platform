package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.codeaudit.code_audit_backend.repository.AuditPlanUnitRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S6/TODO-074 前端计划页数据源——审计计划只读端点。
 * 空态兼容：无计划返回空集合（前端渲染空态，不炸）。
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class AuditPlanViewController {

    @Autowired(required = false)
    private AuditPlanRepository planRepository;

    @Autowired(required = false)
    private AuditPlanUnitRepository unitRepository;

    /** 项目维度的计划列表（最新在前）。 */
    @GetMapping("/projects/{projectId}/plans")
    public ResponseEntity<Map<String, Object>> projectPlans(@PathVariable("projectId") Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> plans = new ArrayList<Map<String, Object>>();
        try {
            if (planRepository != null) {
                List<AuditPlanEntity> entities = planRepository.findByProjectIdOrderByIdDesc(projectId);
                for (AuditPlanEntity entity : entities) {
                    Map<String, Object> view = new LinkedHashMap<String, Object>();
                    view.put("id", entity.getId());
                    view.put("projectId", entity.getProjectId());
                    view.put("scene", entity.getScene());
                    view.put("mode", entity.getMode());
                    view.put("status", entity.getStatus());
                    view.put("totalBeforeCap", entity.getTotalBeforeCap());
                    view.put("truncated", entity.getTruncated());
                    view.put("mandatoryCount", entity.getMandatoryCount());
                    view.put("createdAt", entity.getCreatedAt() != null
                            ? entity.getCreatedAt().toString() : null);
                    if (unitRepository != null) {
                        List<AuditPlanUnitEntity> units =
                                unitRepository.findByPlanIdOrderByIdAsc(entity.getId());
                        view.put("unitCount", Integer.valueOf(units.size()));
                        // 来源分布
                        Map<String, Integer> originDist = new LinkedHashMap<String, Integer>();
                        // 状态分布
                        Map<String, Integer> statusDist = new LinkedHashMap<String, Integer>();
                        int mandatoryMissing = 0;
                        for (AuditPlanUnitEntity unit : units) {
                            for (String origin : unit.getOrigins() != null
                                    ? unit.getOrigins().split(",") : new String[0]) {
                                String key = origin.trim();
                                if (!key.isEmpty()) {
                                    Integer count = originDist.get(key);
                                    originDist.put(key, count == null ? Integer.valueOf(1)
                                            : Integer.valueOf(count + 1));
                                }
                            }
                            Integer statusCount = statusDist.get(unit.getStatus());
                            statusDist.put(unit.getStatus(), statusCount == null ? Integer.valueOf(1)
                                    : Integer.valueOf(statusCount + 1));
                            if (unit.isMandatory() && !"AUDITED".equals(unit.getStatus())
                                    && !"SKIPPED".equals(unit.getStatus())) {
                                mandatoryMissing++;
                            }
                        }
                        view.put("originDist", originDist);
                        view.put("statusDist", statusDist);
                        view.put("mandatoryMissing", Integer.valueOf(mandatoryMissing));
                        view.put("mandatoryDispositionRate", units.isEmpty() ? Double.valueOf(1.0)
                                : Double.valueOf((units.size() - countNonTerminal(units)) / (double) units.size()));
                    }
                    plans.add(view);
                }
            }
        } catch (Exception e) {
            log.warn("计划列表查询失败 projectId={}: {}", projectId, e.getMessage());
        }
        body.put("plans", plans);
        return ResponseEntity.ok(body);
    }

    /** 计划单元明细。 */
    @GetMapping("/plans/{planId}/units")
    public ResponseEntity<Map<String, Object>> planUnits(@PathVariable("planId") Long planId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> units = new ArrayList<Map<String, Object>>();
        try {
            if (unitRepository != null) {
                for (AuditPlanUnitEntity entity : unitRepository.findByPlanIdOrderByIdAsc(planId)) {
                    Map<String, Object> view = new LinkedHashMap<String, Object>();
                    view.put("unitKey", entity.getUnitKey());
                    view.put("origins", entity.getOrigins() != null
                            ? entity.getOrigins().split(",") : new String[0]);
                    view.put("mandatory", Boolean.valueOf(entity.isMandatory()));
                    view.put("priority", entity.getPriority());
                    view.put("depth", entity.getDepth());
                    view.put("status", entity.getStatus());
                    view.put("evidenceJson", entity.getEvidenceJson());
                    units.add(view);
                }
            }
        } catch (Exception e) {
            log.warn("计划单元查询失败 planId={}: {}", planId, e.getMessage());
        }
        body.put("units", units);
        return ResponseEntity.ok(body);
    }

    /**
     * S7/TODO-075 前端台账视图数据源：计划单元状态聚合为覆盖报告
     * {coverageRate, statusDist, skipReasons（SKIPPED 单元的 evidenceJson 内 reason）,
     * cost{llmCalls 从 evidenceJson 汇总}, uncoveredUnits[非终态单元]}。
     */
    @GetMapping("/plans/{planId}/coverage")
    public ResponseEntity<Map<String, Object>> planCoverage(@PathVariable("planId") Long planId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        try {
            if (unitRepository == null) {
                body.put("coverageRate", Double.valueOf(0));
                return ResponseEntity.ok(body);
            }
            List<AuditPlanUnitEntity> units = unitRepository.findByPlanIdOrderByIdAsc(planId);
            int total = units.size();
            int audited = 0;
            int skipped = 0;
            int dispatched = 0;
            int pending = 0;
            long llmCalls = 0;
            long durationMs = 0;
            Map<String, Integer> skipReasons = new LinkedHashMap<String, Integer>();
            List<Map<String, Object>> uncovered = new ArrayList<Map<String, Object>>();
            for (AuditPlanUnitEntity unit : units) {
                String status = unit.getStatus();
                if ("AUDITED".equals(status)) {
                    audited++;
                } else if ("SKIPPED".equals(status)) {
                    skipped++;
                    String reason = extractSkipReason(unit.getEvidenceJson());
                    if (reason != null) {
                        Integer count = skipReasons.get(reason);
                        skipReasons.put(reason, count == null ? Integer.valueOf(1) : Integer.valueOf(count + 1));
                    }
                } else if ("DISPATCHED".equals(status)) {
                    dispatched++;
                } else {
                    pending++;
                }
                if (!"AUDITED".equals(status) && !"SKIPPED".equals(status)) {
                    Map<String, Object> u = new LinkedHashMap<String, Object>();
                    u.put("unitKey", unit.getUnitKey());
                    u.put("origins", unit.getOrigins());
                    u.put("mandatory", Boolean.valueOf(unit.isMandatory()));
                    u.put("status", status);
                    u.put("depth", unit.getDepth());
                    uncovered.add(u);
                }
                // 成本：evidenceJson 中的 llmCalls/durationMs（AuditBatchPlanCoordinator 记账）
                long[] cost = extractCost(unit.getEvidenceJson());
                llmCalls += cost[0];
                durationMs += cost[1];
            }
            body.put("totalUnits", Integer.valueOf(total));
            body.put("audited", Integer.valueOf(audited));
            body.put("skipped", Integer.valueOf(skipped));
            body.put("dispatched", Integer.valueOf(dispatched));
            body.put("pending", Integer.valueOf(pending));
            body.put("coverageRate", Double.valueOf(total == 0 ? 0 : (audited + skipped) / (double) total));
            body.put("skipReasons", skipReasons);
            java.util.Map<String, Long> cost = new LinkedHashMap<String, Long>();
            cost.put("llmCalls", Long.valueOf(llmCalls));
            cost.put("durationMs", Long.valueOf(durationMs));
            body.put("cost", cost);
            body.put("uncoveredUnits", uncovered);

            // S7/TODO-075：双口径覆盖率——按 depth 分组（DEEP/SAMPLE/DIFF_ONLY）
            Map<String, Map<String, Object>> depthDist = new LinkedHashMap<String, Map<String, Object>>();
            for (String depthKey : new String[] { "DEEP", "SAMPLE", "DIFF_ONLY" }) {
                int dTotal = 0;
                int dAudited = 0;
                int dSkipped = 0;
                for (AuditPlanUnitEntity unit : units) {
                    if (!depthKey.equals(unit.getDepth())) {
                        continue;
                    }
                    dTotal++;
                    if ("AUDITED".equals(unit.getStatus()) || "SKIPPED".equals(unit.getStatus())) {
                        dAudited++;
                    }
                    if ("SKIPPED".equals(unit.getStatus())) {
                        dSkipped++;
                    }
                }
                Map<String, Object> bucket = new LinkedHashMap<String, Object>();
                bucket.put("total", Integer.valueOf(dTotal));
                bucket.put("audited", Integer.valueOf(dAudited));
                bucket.put("skipped", Integer.valueOf(dSkipped));
                bucket.put("rate", Double.valueOf(dTotal == 0 ? 0 : dAudited / (double) dTotal));
                depthDist.put(depthKey, bucket);
            }
            body.put("depthDist", depthDist);
        } catch (Exception e) {
            log.warn("覆盖报告查询失败 planId={}: {}", planId, e.getMessage());
            body.put("coverageRate", Double.valueOf(0));
        }
        return ResponseEntity.ok(body);
    }

    /** SKIPPED 单元的跳过原因（evidenceJson 中的 skipReason 字段）。 */
    private static String extractSkipReason(String evidenceJson) {
        if (evidenceJson == null || evidenceJson.isEmpty()) {
            return null;
        }
        try {
            com.fasterxml.jackson.databind.JsonNode node =
                    new com.fasterxml.jackson.databind.ObjectMapper().readTree(evidenceJson);
            return node.path("skipReason").asText(null);
        } catch (Exception e) {
            return null;
        }
    }

    /** evidenceJson 中的 [llmCalls, durationMs]。 */
    private static long[] extractCost(String evidenceJson) {
        if (evidenceJson == null || evidenceJson.isEmpty()) {
            return new long[] { 0, 0 };
        }
        try {
            com.fasterxml.jackson.databind.JsonNode node =
                    new com.fasterxml.jackson.databind.ObjectMapper().readTree(evidenceJson);
            return new long[] { node.path("llmCalls").asLong(0), node.path("durationMs").asLong(0) };
        } catch (Exception e) {
            return new long[] { 0, 0 };
        }
    }

    private static int countNonTerminal(List<AuditPlanUnitEntity> units) {
        int count = 0;
        for (AuditPlanUnitEntity unit : units) {
            if (!"AUDITED".equals(unit.getStatus()) && !"SKIPPED".equals(unit.getStatus())) {
                count++;
            }
        }
        return count;
    }
}
