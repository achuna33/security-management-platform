package com.codeaudit.aiauditworker.controller;

import com.codeaudit.aiauditworker.model.AiAuditRunHandle;
import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import com.codeaudit.aiauditworker.model.AiAuditRunStatus;
import com.codeaudit.aiauditworker.service.AiAuditRunStore;
import com.codeaudit.aiauditworker.service.RunLogBuffer;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/worker/v1/ai-audit")
public class AiAuditWorkerController {

    private final AiAuditRunStore runStore;

    @Value("${ai-audit-worker.admin-token:}")
    private String adminToken;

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

    /**
     * worker 日志通道（fail-closed）：admin-token 未配置时一律 401（配置后由
     * WorkerAuthInterceptor 校验）。返回环形缓冲尾部 text/plain（含 CLI stdout 尾部）。
     */
    @GetMapping(value = "/runs/{runId}/logs", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> logs(@PathVariable String runId,
                                       @RequestParam(defaultValue = "500") int tail) {
        if (adminToken == null || adminToken.trim().isEmpty()) {
            throw new com.codeaudit.aiauditworker.common.WorkerHttpException(
                    com.codeaudit.aiauditworker.common.WorkerErrorCode.UNAUTHORIZED,
                    "ai-audit-worker.admin-token 未配置，logs 端点拒绝服务");
        }
        RunLogBuffer buffer = runStore.runLog(runId);
        if (buffer == null) {
            throw new com.codeaudit.aiauditworker.common.WorkerHttpException(
                    com.codeaudit.aiauditworker.common.WorkerErrorCode.NOT_FOUND,
                    "ai-audit run not found: " + runId);
        }
        AiAuditRunStatus status = runStore.status(runId);
        int max = Math.max(1, Math.min(tail, 5000));
        List<String> lines = buffer.tail(max);
        String header = "# 引擎=AI_MEM 来源=worker 状态="
                + (status != null ? status.state() : "UNKNOWN")
                + " 已截断=" + buffer.isTruncated() + " 行数=" + lines.size();
        StringBuilder content = new StringBuilder(header).append('\n');
        for (String line : lines) {
            content.append(line).append('\n');
        }
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("text/plain; charset=utf-8"))
                .body(content.toString());
    }
}
