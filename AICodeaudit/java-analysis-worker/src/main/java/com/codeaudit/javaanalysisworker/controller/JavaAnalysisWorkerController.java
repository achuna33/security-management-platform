package com.codeaudit.javaanalysisworker.controller;

import com.codeaudit.javaanalysisworker.common.WorkerErrorCode;
import com.codeaudit.javaanalysisworker.common.WorkerHttpException;
import com.codeaudit.javaanalysisworker.dto.AnalysisHandle;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import com.codeaudit.javaanalysisworker.dto.AnalysisStatus;
import com.codeaudit.javaanalysisworker.service.AnalysisRunStore;
import com.codeaudit.javaanalysisworker.service.RunLogBuffer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;
import java.util.List;

@RestController
@RequestMapping("/worker/v1/analysis-runs")
public class JavaAnalysisWorkerController {

    private final AnalysisRunStore analysisRunStore;

    @Value("${java-analysis-worker.admin-token:}")
    private String adminToken;

    public JavaAnalysisWorkerController(AnalysisRunStore analysisRunStore) {
        this.analysisRunStore = analysisRunStore;
    }

    @PostMapping
    public AnalysisHandle submit(@Valid @RequestBody AnalysisRequest request) {
        return analysisRunStore.submit(request);
    }

    @GetMapping("/{analysisRunId}")
    public AnalysisStatus query(@PathVariable String analysisRunId) {
        return analysisRunStore.status(analysisRunId);
    }

    @PostMapping("/{analysisRunId}/cancel")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void cancel(@PathVariable String analysisRunId) {
        analysisRunStore.cancel(analysisRunId);
    }

    @GetMapping("/{analysisRunId}/result")
    public AnalysisResult result(@PathVariable String analysisRunId) {
        AnalysisResult result = analysisRunStore.result(analysisRunId);
        if (result == null) {
            throw new WorkerHttpException(WorkerErrorCode.WORKER_RESULT_NOT_READY,
                    "analysis run not completed");
        }
        return result;
    }

    /**
     * worker 日志通道（fail-closed）：admin-token 未配置时一律 401（配置后由
     * WorkerAuthInterceptor 常量时间校验）。返回环形缓冲尾部 text/plain。
     */
    @GetMapping(value = "/{analysisRunId}/logs", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> logs(@PathVariable String analysisRunId,
                                       @RequestParam(defaultValue = "500") int tail) {
        if (adminToken == null || adminToken.trim().isEmpty()) {
            throw new WorkerHttpException(WorkerErrorCode.UNAUTHORIZED,
                    "java-analysis-worker.admin-token 未配置，logs 端点拒绝服务");
        }
        RunLogBuffer buffer = analysisRunStore.runLog(analysisRunId);
        if (buffer == null) {
            // run 不存在（submit 时必建日志缓冲）
            throw new WorkerHttpException(WorkerErrorCode.NOT_FOUND, "analysis run not found");
        }
        AnalysisStatus status = analysisRunStore.status(analysisRunId);
        int max = Math.max(1, Math.min(tail, 5000));
        List<String> lines = buffer.tail(max);
        String header = "# 引擎=JAVA_DEEP 来源=worker 状态="
                + (status != null ? status.getState() : "UNKNOWN")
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
