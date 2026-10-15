package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/defects")
@RequiredArgsConstructor
public class DefectController {

    private static final Logger logger = LoggerFactory.getLogger(DefectController.class);

    private final VulnerabilityService vulnerabilityService;
    private final ComponentScanQueryService componentScanQueryService;
    private final ProjectConfigService projectConfigService;
    private final AuditTaskRepository auditTaskRepository;

    @GetMapping
    public ResponseEntity<Map<String, Object>> getDefects(@RequestParam(required = false) Long projectId,
                                                          @RequestParam(required = false) Long taskId,
                                                          @RequestParam(required = false) String engine) {
        logger.info("Received request for defects with projectId: {}", projectId);
        
        if (projectId == null) {
            logger.warn("Invalid request: projectId is null");
            return ResponseEntity.badRequest().build();
        }

        String resolvedEngine = resolveEngine(projectId, engine);
        Long resolvedTaskId = resolveTaskId(projectId, taskId, resolvedEngine);

        // 从漏洞服务获取漏洞数据
        logger.info("Fetching vulnerabilities for projectId: {}", projectId);
        List<VulnerabilityDTO> vulnerabilities = vulnerabilityService
                .getVulnerabilitiesByFilter(projectId, resolvedTaskId, resolvedEngine, null, null)
                .stream()
                .filter(v -> !"SCA".equalsIgnoreCase(v.getType()))
                .collect(Collectors.toList());
        logger.info("Found {} code defects for projectId: {} (SCA excluded)", vulnerabilities.size(), projectId);

        // 转换为前端期望的格式
        List<Map<String, Object>> defects = vulnerabilities.stream().map(vulnerability -> {
            Map<String, Object> defect = new java.util.HashMap<>();
            defect.put("id", vulnerability.getId());
            defect.put("projectId", vulnerability.getProjectId());
            defect.put("severity", vulnerability.getSeverity() != null ? vulnerability.getSeverity().toUpperCase() : "");
            defect.put("ruleName", vulnerability.getDescription());
            defect.put("name", vulnerability.getName());
            defect.put("ruleType", vulnerability.getType());
            defect.put("methodName", vulnerability.getMethodName() != null ? vulnerability.getMethodName() : ""); // 从vulnerability中可能无法直接获取方法名
            defect.put("className", vulnerability.getFile());
            defect.put("lineNumber", vulnerability.getLine() != null ? vulnerability.getLine() : ""); // 从vulnerability中可能无法直接获取行号
            defect.put("sourceCode", ""); // 从vulnerability中可能无法直接获取源代码
            defect.put("status", vulnerability.getStatus());
            defect.put("createTime", vulnerability.getDetectedTime() != null ? vulnerability.getDetectedTime().toString() : "");
            // 返回所有数据库字段
            defect.put("file", vulnerability.getFile());
            defect.put("recommendation", vulnerability.getRecommendation());
            defect.put("sourceLink", vulnerability.getSourceLink());
            defect.put("callGraph", vulnerability.getCallGraph());
            defect.put("hit", vulnerability.getHit());
            defect.put("proofStatus", vulnerability.getProofStatus());
            defect.put("confidenceScore", vulnerability.getConfidenceScore());
            defect.put("findingFingerprint", vulnerability.getFindingFingerprint());
            defect.put("aiAuditResult", vulnerability.getAiAuditResult());
            defect.put("aiAuditConclusion", vulnerability.getAiAuditConclusion());
            defect.put("findingId", vulnerability.getFindingId());
            defect.put("vulnNo", vulnerability.getVulnNo());
            defect.put("diffStatus", vulnerability.getDiffStatus());
            defect.put("aiSuggestedStatus", vulnerability.getAiSuggestedStatus());
            // 多路径污点统计（来自最新证据的 scoreBreakdown；无证据为 null，前端按单路径展示）
            defect.put("pathTotal", vulnerability.getPathTotal());
            defect.put("pathCompleted", vulnerability.getPathCompleted());
            defect.put("pathSinkConfirmed", vulnerability.getPathSinkConfirmed());
            defect.put("pathChains", vulnerability.getPathChains());
            defect.put("engine", vulnerability.getEngine());
            defect.put("discoverySource", vulnerability.getDiscoverySource() != null ? vulnerability.getDiscoverySource() : "SAST");
            defect.put("degradationReason", vulnerability.getDegradationReason());
            defect.put("entryReach", vulnerability.getEntryReach());
            // TODO-138：Web 输入源标记——白名单遗漏曾导致列表行不带标记，前端全按 UNKNOWN、筛选「有 Web 输入源」恒空
            defect.put("inputSourceMark", vulnerability.getInputSourceMark());
            defect.put("inputSourceCategories", vulnerability.getInputSourceCategories());
            return defect;
        }).collect(Collectors.toList());

        // 统计总缺陷数量
        int total = defects.size();

        // 按类型统计缺陷数量
        Map<String, Long> byType = vulnerabilities.stream()
                .collect(Collectors.groupingBy(
                        v -> v.getType() != null ? v.getType() : "unknown",
                        Collectors.counting()
                ));
        logger.info("Defect statistics - Total: {}, By Type: {}", total, byType);

        // 构建响应数据
        Map<String, Object> response = new java.util.HashMap<>();
        response.put("total", total);
        response.put("byType", byType);
        response.put("defects", defects);
        response.put("componentSummary", componentScanQueryService.getComponentSummary(projectId, resolvedTaskId, resolvedEngine));
        response.put("taskId", resolvedTaskId);
        response.put("engine", resolvedEngine);
        response.put("projectEngine", resolvedEngine);
        response.put("scanFinishedAt", resolvedTaskId != null
                ? auditTaskRepository.findById(resolvedTaskId)
                        .map(t -> t.getEndTime() != null ? t.getEndTime().toString() : null)
                        .orElse(null)
                : null);

        logger.info("Returning defect data for projectId: {}", projectId);
        return ResponseEntity.ok(response);
    }

    private String resolveEngine(Long projectId, String engine) {
        if (engine != null && !engine.trim().isEmpty()) {
            return AnalysisEngineCodes.normalize(engine);
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config != null) {
            return AnalysisEngineCodes.normalize(config.getEngine());
        }
        return AnalysisEngineCodes.INTERNAL;
    }

    private Long resolveTaskId(Long projectId, Long taskId, String engine) {
        if (taskId != null) {
            return taskId;
        }
        if (projectId == null) {
            return null;
        }
        Map<String, Object> summary = componentScanQueryService.getComponentSummary(projectId, null, engine);
        Object value = summary.get("taskId");
        return value instanceof Long ? (Long) value : null;
    }
}
