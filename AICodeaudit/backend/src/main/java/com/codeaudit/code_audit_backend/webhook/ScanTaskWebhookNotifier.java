package com.codeaudit.code_audit_backend.webhook;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateResponse;
import com.codeaudit.code_audit_backend.gate.dto.GateSummary;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class ScanTaskWebhookNotifier {

    private final WebhookDispatcher webhookDispatcher;
    private final AuditTaskRepository auditTaskRepository;
    private final VulnerabilityService vulnerabilityService;

    public void onTaskCompleted(Long taskId) {
        AuditTask task = loadTask(taskId);
        Map<String, Object> summary = buildSummary(task);
        Map<String, Object> data = baseTaskData(task, summary);
        data.put("status", "success");
        data.put("gatePassed", null);
        webhookDispatcher.dispatchEvent("scan.task.completed", task.getProject().getId(), data);
        if (hasHighSeverity(summary)) {
            webhookDispatcher.dispatchEvent("vulnerability.high_found", task.getProject().getId(), data);
        }
    }

    public void onTaskFailed(Long taskId, String status) {
        AuditTask task = loadTask(taskId);
        Map<String, Object> data = baseTaskData(task, emptySummary());
        data.put("status", status);
        data.put("errorMessage", task.getErrorMessage());
        String event = "cancelled".equalsIgnoreCase(status)
                ? "scan.task.cancelled"
                : "scan.task.failed";
        webhookDispatcher.dispatchEvent(event, task.getProject().getId(), data);
    }

    public void onGateThresholdExceeded(AuditTask task, GateEvaluateResponse gateResult) {
        Map<String, Object> summary = toMap(gateResult.getSummary());
        Map<String, Object> data = baseTaskData(task, summary);
        data.put("status", "success");
        data.put("gatePassed", Boolean.FALSE);
        data.put("blockingCount", gateResult.getSummary().getBlocking());
        data.put("reportUrl", gateResult.getReportUrl());
        webhookDispatcher.dispatchEvent("vulnerability.threshold_exceeded", task.getProject().getId(), data);
    }

    private AuditTask loadTask(Long taskId) {
        return auditTaskRepository.findById(taskId)
                .orElseThrow(() -> new IllegalArgumentException("任务不存在: " + taskId));
    }

    private Map<String, Object> baseTaskData(AuditTask task, Map<String, Object> summary) {
        Map<String, Object> data = new HashMap<String, Object>();
        data.put("taskId", task.getId());
        data.put("projectId", task.getProject().getId());
        data.put("projectName", task.getProject().getName());
        data.put("revision", task.getRevision());
        data.put("engine", task.getEngine());
        data.put("summary", summary);
        data.put("reportUrl", "/defect-audit?projectId=" + task.getProject().getId() + "&taskId=" + task.getId());
        if (task.getStartTime() != null && task.getEndTime() != null) {
            data.put("durationSeconds", Duration.between(task.getStartTime(), task.getEndTime()).getSeconds());
        }
        return data;
    }

    private Map<String, Object> buildSummary(AuditTask task) {
        List<VulnerabilityDTO> vulns = vulnerabilityService.getVulnerabilitiesByFilter(
                task.getProject().getId(), task.getId(), null, null);
        Map<String, Object> summary = new HashMap<String, Object>();
        summary.put("total", vulns.size());
        summary.put("critical", countSeverity(vulns, "CRITICAL"));
        summary.put("high", countSeverity(vulns, "HIGH"));
        summary.put("medium", countSeverity(vulns, "MEDIUM"));
        summary.put("low", countSeverity(vulns, "LOW"));
        return summary;
    }

    private Map<String, Object> emptySummary() {
        Map<String, Object> summary = new HashMap<String, Object>();
        summary.put("total", 0);
        summary.put("critical", 0);
        summary.put("high", 0);
        summary.put("medium", 0);
        summary.put("low", 0);
        return summary;
    }

    private Map<String, Object> toMap(GateSummary summary) {
        Map<String, Object> map = new HashMap<String, Object>();
        map.put("critical", summary.getCritical());
        map.put("high", summary.getHigh());
        map.put("medium", summary.getMedium());
        map.put("low", summary.getLow());
        map.put("blocking", summary.getBlocking());
        return map;
    }

    private boolean hasHighSeverity(Map<String, Object> summary) {
        Object critical = summary.get("critical");
        Object high = summary.get("high");
        return toInt(critical) > 0 || toInt(high) > 0;
    }

    private int countSeverity(List<VulnerabilityDTO> vulns, String severity) {
        String target = severity.toUpperCase(Locale.ROOT);
        int count = 0;
        for (VulnerabilityDTO vuln : vulns) {
            if (vuln.getSeverity() != null
                    && target.equals(vuln.getSeverity().trim().toUpperCase(Locale.ROOT))) {
                count++;
            }
        }
        return count;
    }

    private int toInt(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        return 0;
    }
}
