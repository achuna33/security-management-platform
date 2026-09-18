package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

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

    public Optional<AnalysisRun> find(String analysisRunId) {
        if (analysisRunId == null || analysisRunId.trim().isEmpty()) {
            return Optional.empty();
        }
        return analysisRunRepository.findByAnalysisRunId(analysisRunId);
    }

    /**
     * 把 analysis_runs 行投影成引擎 collect 结果。进程内缓存过期后仍可取到终态与指标，
     * findings 已落漏洞表，此处不回放候选列表。
     */
    public AnalysisResult toResult(AnalysisRun run) {
        if (run == null) {
            return null;
        }
        AnalysisState state = mapState(run.getStatus());
        return AnalysisResult.builder()
                .analysisRunId(run.getAnalysisRunId())
                .state(state)
                .completeness(run.getCompletenessStatus())
                .engine(defaultText(run.getEffectiveEngine(), run.getEngine()))
                .requestedEngine(run.getRequestedEngine())
                .effectiveEngine(defaultText(run.getEffectiveEngine(), run.getEngine()))
                .degradedReason(run.getDegradedReason())
                .analyzerVersion(run.getAnalyzerVersion())
                .modelPackVersion(run.getModelPackVersion())
                .profile(run.getProfile())
                .metrics(fromJson(run.getMetricsJson(), AnalysisMetrics.class))
                .warnings(fromJsonList(run.getWarningsJson(), AnalysisWarning.class))
                .build();
    }

    public void complete(AnalysisResult result) {
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(result.getAnalysisRunId()).orElse(null);
        if (run == null) {
            return;
        }
        if (run.getStatus() == AnalysisRun.RunStatus.CANCELLED
                || run.getStatus() == AnalysisRun.RunStatus.TIMEOUT) {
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

    private static AnalysisState mapState(AnalysisRun.RunStatus status) {
        if (status == null) {
            return AnalysisState.QUEUED;
        }
        switch (status) {
            case RUNNING:
                return AnalysisState.RUNNING;
            case COMPLETED:
                return AnalysisState.COMPLETED;
            case FAILED:
                return AnalysisState.FAILED;
            case CANCELLED:
                return AnalysisState.CANCELLED;
            case TIMEOUT:
                return AnalysisState.TIMEOUT;
            default:
                return AnalysisState.QUEUED;
        }
    }

    private <T> T fromJson(String json, Class<T> type) {
        if (json == null || json.trim().isEmpty() || type == null) {
            return null;
        }
        try {
            return objectMapper.readValue(json, type);
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    private <T> List<T> fromJsonList(String json, Class<T> elementType) {
        if (json == null || json.trim().isEmpty() || elementType == null) {
            return Collections.emptyList();
        }
        try {
            return objectMapper.readValue(json,
                    objectMapper.getTypeFactory().constructCollectionType(List.class, elementType));
        } catch (JsonProcessingException e) {
            return Collections.emptyList();
        }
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
