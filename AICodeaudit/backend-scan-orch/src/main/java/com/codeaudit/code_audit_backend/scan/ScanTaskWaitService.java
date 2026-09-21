package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class ScanTaskWaitService {

    private static final long DEFAULT_POLL_MS = 1000L;
    private static final long DEFAULT_TIMEOUT_MS = 3600_000L;

    private final AuditTaskService auditTaskService;
    private final ObjectMapper objectMapper;

    public AuditTaskDTO waitForCompletion(Long taskId) throws InterruptedException {
        return waitForCompletion(taskId, DEFAULT_POLL_MS, DEFAULT_TIMEOUT_MS);
    }

    public AuditTaskDTO waitForCompletion(Long taskId, long pollIntervalMs, long timeoutMs)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            AuditTaskDTO task = auditTaskService.getAuditTaskById(taskId);
            AuditTask.TaskStatus status = AuditTask.TaskStatus.valueOf(task.getStatus());
            if (isTerminal(status)) {
                return task;
            }
            Thread.sleep(pollIntervalMs);
        }
        throw new IllegalStateException("扫描任务等待超时: taskId=" + taskId);
    }

    /**
     * 摘要契约不再包含全量 {@code engineResult}。发现以漏洞表为准，此处恒为空或历史残留剥离后的空 map。
     */
    @SuppressWarnings("unchecked")
    public Map<Long, List<Map<String, Object>>> extractEngineResult(AuditTaskDTO task) {
        if (task.getResultSummary() == null) {
            return Collections.emptyMap();
        }
        Object engineResult = task.getResultSummary().get("engineResult");
        if (engineResult instanceof Map) {
            Map<Long, List<Map<String, Object>>> converted = objectMapper.convertValue(
                    engineResult,
                    new TypeReference<Map<Long, List<Map<String, Object>>>>() { }
            );
            return converted != null ? converted : Collections.emptyMap();
        }
        return Collections.emptyMap();
    }

    private boolean isTerminal(AuditTask.TaskStatus status) {
        return status == AuditTask.TaskStatus.success
                || status == AuditTask.TaskStatus.failed
                || status == AuditTask.TaskStatus.cancelled
                || status == AuditTask.TaskStatus.timeout;
    }
}
