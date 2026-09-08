package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class AnalysisRunService {

    private final AnalysisRunRepository analysisRunRepository;
    private final ObjectMapper objectMapper;

    public AnalysisRun start(AnalysisRequest request, String engineCode) {
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(request.getAnalysisRunId())
                .orElseGet(AnalysisRun::new);
        run.setAnalysisRunId(request.getAnalysisRunId());
        run.setProjectId(request.getProjectId());
        run.setAuditTaskId(request.getTaskId());
        run.setRevision(request.getRevision());
        run.setEngine(engineCode);
        run.setRequestedEngine(defaultText(request != null ? request.getEngine() : null, engineCode));
        run.setEffectiveEngine(engineCode);
        run.setDegradedReason(null);
        run.setProfile(request.getProfile());
        run.setArtifactSha256(request.getArtifactSha256());
        run.setModelPackVersion(request.getModelPackVersion());
        run.setBaselineRunId(request.getBaselineRunId());
        run.setStatus(AnalysisRun.RunStatus.RUNNING);
        run.setCompletenessStatus(null);
        run.setStartedAt(LocalDateTime.now());
        run.setCompletedAt(null);
        run.setErrorMessage(null);
        return analysisRunRepository.save(run);
    }

    public void complete(AnalysisResult result) {
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(result.getAnalysisRunId()).orElse(null);
        if (run == null) {
            return;
        }
        run.setStatus(AnalysisRun.RunStatus.COMPLETED);
        run.setCompletenessStatus(result.getCompleteness() != null
                ? result.getCompleteness()
                : AnalysisCompleteness.COMPLETE);
        run.setRequestedEngine(defaultText(result.getRequestedEngine(), run.getRequestedEngine()));
        String effectiveEngine = defaultText(result.getEffectiveEngine(), defaultText(result.getEngine(), run.getEngine()));
        run.setEffectiveEngine(effectiveEngine);
        run.setEngine(effectiveEngine);
        run.setDegradedReason(defaultText(result.getDegradedReason(), run.getDegradedReason()));
        run.setAnalyzerVersion(result.getAnalyzerVersion());
        run.setModelPackVersion(result.getModelPackVersion());
        run.setMetricsJson(toJson(result.getMetrics()));
        run.setArtifactRefsJson(toJson(result.getArtifacts()));
        run.setWarningsJson(toJson(result.getWarnings()));
        run.setCompletedAt(LocalDateTime.now());
        analysisRunRepository.save(run);
    }

    public void fail(AnalysisRequest request, String engineCode, Exception error) {
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(request.getAnalysisRunId())
                .orElseGet(AnalysisRun::new);
        fail(run, request, engineCode, AnalysisRun.RunStatus.FAILED, error != null ? error.getMessage() : null);
    }

    /** run 被取消：状态机落 CANCELLED 终态（区别于执行失败）。 */
    public void cancel(AnalysisRequest request, String engineCode, String reason) {
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(request.getAnalysisRunId())
                .orElseGet(AnalysisRun::new);
        fail(run, request, engineCode, AnalysisRun.RunStatus.CANCELLED, reason);
    }

    /** run 超过时间预算：状态机落 TIMEOUT 终态。 */
    public void timeout(AnalysisRequest request, String engineCode, String reason) {
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(request.getAnalysisRunId())
                .orElseGet(AnalysisRun::new);
        fail(run, request, engineCode, AnalysisRun.RunStatus.TIMEOUT, reason);
    }

    private void fail(AnalysisRun run, AnalysisRequest request, String engineCode,
                      AnalysisRun.RunStatus status, String reason) {
        run.setAnalysisRunId(request.getAnalysisRunId());
        run.setProjectId(request.getProjectId());
        run.setAuditTaskId(request.getTaskId());
        run.setRevision(request.getRevision());
        run.setEngine(engineCode);
        run.setRequestedEngine(defaultText(request != null ? request.getEngine() : null, engineCode));
        run.setEffectiveEngine(engineCode);
        run.setDegradedReason(reason);
        run.setProfile(request.getProfile());
        run.setArtifactSha256(request.getArtifactSha256());
        run.setStatus(status);
        run.setCompletenessStatus(AnalysisCompleteness.FAILED);
        run.setErrorMessage(reason);
        run.setCompletedAt(LocalDateTime.now());
        analysisRunRepository.save(run);
    }

    private String defaultText(String value, String fallback) {
        return org.springframework.util.StringUtils.hasText(value) ? value : fallback;
    }

    private String toJson(Object value) {
        if (value == null) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            return "{\"serializationError\":\"" + e.getMessage().replace("\"", "'") + "\"}";
        }
    }
}
