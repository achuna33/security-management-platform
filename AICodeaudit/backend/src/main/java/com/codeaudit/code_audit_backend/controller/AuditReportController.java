package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.report.AuditReport;
import com.codeaudit.code_audit_backend.audit.report.AuditReportRepository;
import com.codeaudit.code_audit_backend.audit.report.AuditReportService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@RestController
@RequestMapping("/api/ai-audit/report")
@RequiredArgsConstructor
@Slf4j
public class AuditReportController {

    private final AuditReportService auditReportService;
    private final AuditReportRepository auditReportRepository;

    @GetMapping(value = "/generate-md", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter generateMd(@RequestParam Long projectId) {
        log.info("开始生成 MD 报告 projectId={}", projectId);
        SseEmitter emitter = new SseEmitter(300_000L);

        ExecutorService executor = Executors.newSingleThreadExecutor();
        executor.submit(() -> {
            try {
                auditReportService.generateAndStream(projectId, emitter);
            } catch (Exception e) {
                log.error("报告生成线程异常: {}", e.getMessage(), e);
                try {
                    Map<String, Object> errData = ErrorResponses.toHttpBody(
                            ErrorCode.INTERNAL_ERROR, e.getMessage(), null);
                    emitter.send(SseEmitter.event().name("error").data(errData));
                    emitter.complete();
                } catch (Exception ignored) {}
            } finally {
                executor.shutdown();
            }
        });

        return emitter;
    }

    @GetMapping("/{projectId}/latest")
    public ResponseEntity<Map<String, Object>> getLatestReport(@PathVariable Long projectId) {
        AuditReport report = auditReportRepository
                .findTopByProjectIdOrderByCreatedAtDesc(projectId)
                .orElse(null);

        if (report == null) {
            return ResponseEntity.notFound().build();
        }

        Map<String, Object> result = new HashMap<>();
        result.put("id", report.getId());
        result.put("projectId", report.getProjectId());
        result.put("mdContent", report.getMdContent());
        result.put("qualityScore", report.getQualityScore());
        result.put("retryCount", report.getRetryCount());
        result.put("validationIssues", report.getValidationIssues());
        result.put("inputSummary", report.getInputSummary());
        result.put("status", report.getStatus());
        result.put("createdAt", report.getCreatedAt() != null ? report.getCreatedAt().toString() : null);

        return ResponseEntity.ok(result);
    }
}
