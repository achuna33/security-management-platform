package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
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

    @GetMapping
    public ResponseEntity<Map<String, Object>> getDefects(@RequestParam(required = false) Long projectId) {
        logger.info("Received request for defects with projectId: {}", projectId);
        
        if (projectId == null) {
            logger.warn("Invalid request: projectId is null");
            return ResponseEntity.badRequest().build();
        }

        // 从漏洞服务获取漏洞数据
        logger.info("Fetching vulnerabilities for projectId: {}", projectId);
        List<VulnerabilityDTO> vulnerabilities = vulnerabilityService.getVulnerabilitiesByProjectId(projectId)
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
            defect.put("aiAuditResult", vulnerability.getAiAuditResult());
            defect.put("aiAuditConclusion", vulnerability.getAiAuditConclusion());
            defect.put("findingId", vulnerability.getFindingId());
            defect.put("diffStatus", vulnerability.getDiffStatus());
            defect.put("aiSuggestedStatus", vulnerability.getAiSuggestedStatus());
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
        response.put("componentSummary", componentScanQueryService.getComponentSummary(projectId));

        logger.info("Returning defect data for projectId: {}", projectId);
        return ResponseEntity.ok(response);
    }
}
