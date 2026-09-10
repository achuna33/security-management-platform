package com.codeaudit.aiauditworker.controller;

import com.codeaudit.aiauditworker.model.AiAuditRunHandle;
import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import com.codeaudit.aiauditworker.model.AiAuditRunStatus;
import com.codeaudit.aiauditworker.service.AiAuditRunStore;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/worker/v1/ai-audit")
public class AiAuditWorkerController {

    private final AiAuditRunStore runStore;

    public AiAuditWorkerController(AiAuditRunStore runStore) {
        this.runStore = runStore;
    }

    @GetMapping("/status")
    public Map<String, Object> status() {
        Map<String, Object> info = new ConcurrentHashMap<>();
        info.put("state", "READY");
        info.put("contractVersion", "ai-audit-1");
        return info;
    }

    @PostMapping("/runs")
    public AiAuditRunHandle submit(@Valid @RequestBody AiAuditRunRequest request) {
        return runStore.submit(request);
    }

    @GetMapping("/runs/{runId}")
    public AiAuditRunStatus status(@PathVariable String runId) {
        return runStore.status(runId);
    }

    @GetMapping("/runs/{runId}/result")
    public AiAuditRunResult result(@PathVariable String runId) {
        AiAuditRunResult result = runStore.result(runId);
        if (result == null) {
            // worker-v1 错误契约：与 java-analysis-worker / verifier 对齐用 409（原为 404）
            throw new com.codeaudit.aiauditworker.common.WorkerHttpException(
                    com.codeaudit.aiauditworker.common.WorkerErrorCode.WORKER_RESULT_NOT_READY,
                    "ai-audit run not completed: " + runId);
        }
        return result;
    }

    @PostMapping("/runs/{runId}/cancel")
    public Map<String, Object> cancel(@PathVariable String runId) {
        runStore.cancel(runId);
        Map<String, Object> response = new ConcurrentHashMap<>();
        response.put("analysisRunId", runId);
        response.put("state", "CANCEL_REQUESTED");
        return response;
    }
}
