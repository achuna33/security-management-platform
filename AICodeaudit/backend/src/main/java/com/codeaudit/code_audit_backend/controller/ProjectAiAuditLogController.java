package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

/**
 * 项目级 AI 审计日志查询（AI 审计工作台「审计日志」抽屉的数据源）。
 *
 * 权限与 /api/system/ai-logs 同级（超管 / system:logs:view / system:ai-logs:view，同 AgentRecordController 惯例）；
 * projectId 由路径强制注入 search，不暴露 projectId 查询参数，避免调用方越范围探测其他项目。
 */
@RestController
@RequestMapping("/api/ai-audit/projects/{projectId}/logs")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:logs:view','perm:system:ai-logs:view')")
public class ProjectAiAuditLogController {

    private final AiAuditLogService aiAuditLogService;

    @GetMapping
    public ResponseEntity<Map<String, Object>> list(
            @PathVariable Long projectId,
            @RequestParam(required = false) String eventType,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Long defectId,
            @RequestParam(required = false) Long jobId,
            @RequestParam(required = false) String operatorUsername,
            @RequestParam(required = false) String scene,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime endTime,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "createdAt") String sortBy,
            @RequestParam(defaultValue = "desc") String sortDir) {
        PageRequest pageable = AiAuditLogQueryUtils.pageable(page, size, sortBy, sortDir);
        Page<AiAuditLogDTO> resultPage = aiAuditLogService.search(
                eventType, status, projectId, defectId, jobId,
                operatorUsername, scene, startTime, endTime, pageable);

        Map<String, Object> response = new HashMap<String, Object>();
        response.put("content", resultPage.getContent());
        response.put("totalElements", resultPage.getTotalElements());
        response.put("totalPages", resultPage.getTotalPages());
        response.put("currentPage", resultPage.getNumber());
        response.put("size", resultPage.getSize());
        return ResponseEntity.ok(response);
    }
}
