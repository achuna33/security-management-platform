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
