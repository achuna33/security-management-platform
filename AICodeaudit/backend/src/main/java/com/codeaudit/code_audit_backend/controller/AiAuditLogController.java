package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.dto.SettingsUsageEventDTO;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/api/system/ai-logs")
@RequiredArgsConstructor
public class AiAuditLogController {

    private final AiAuditLogService aiAuditLogService;

    /** 客户端埋点允许的事件类型（与前端 settingsUsage.ts 对应） */
    private static final Set<String> CLIENT_EVENT_TYPES =
            new HashSet<>(Arrays.asList("SETTINGS_PANEL_VIEW", "SETTINGS_ACTION"));

    @GetMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:logs:view','perm:system:ai-logs:view')")
    public ResponseEntity<Map<String, Object>> list(
            @RequestParam(required = false) String eventType,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Long projectId,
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
        Sort sort = "asc".equalsIgnoreCase(sortDir)
                ? Sort.by(sortBy).ascending()
                : Sort.by(sortBy).descending();
        int safeSize = Math.min(Math.max(size, 1), 200);
        PageRequest pageable = PageRequest.of(page, safeSize, sort);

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

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:logs:view','perm:system:ai-logs:view')")
    public ResponseEntity<?> detail(@PathVariable Long id) {
        AiAuditLogDTO dto = aiAuditLogService.getById(id);
        if (dto == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(dto);
    }

    /**
     * 设置域使用埋点（简化改造 T0）：前端 fire-and-forget 上报，
     * 落 ai_audit_logs（scene = 面板 key）。操作者由服务端解析，
     * 事件类型白名单校验，字段截断防超长。
     */
    @PostMapping("/client-events")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> recordClientEvent(
            @RequestBody SettingsUsageEventDTO event) {
        if (event == null
                || !CLIENT_EVENT_TYPES.contains(event.getEventType())
                || !StringUtils.hasText(event.getScene())) {
            Map<String, Object> bad = new HashMap<>();
            bad.put("success", false);
            bad.put("message", "非法埋点事件");
            return ResponseEntity.badRequest().body(bad);
        }
        String result = "failed".equalsIgnoreCase(event.getResult()) ? "failed" : "success";
        // record 为 @Async，SecurityContext 不传播，操作者须在请求线程解析
        AiAuditLogRecord record = AiAuditLogRecord.of(event.getEventType(), result)
                .operator(LogUtils.resolveUsername())
                .scene(truncate(event.getScene(), 64))
                .detail("action", truncate(event.getAction(), 32))
                .detail("source", truncate(event.getSource(), 32));
        aiAuditLogService.record(record);
        Map<String, Object> body = new HashMap<>();
        body.put("success", true);
        return ResponseEntity.ok(body);
    }

    private static String truncate(String value, int max) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.length() <= max ? trimmed : trimmed.substring(0, max);
    }
}
