package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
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
        // AI_MEM's no-tools compatibility path checkpoints shard progress in
        // audit_summary_json while a run is executing.  A retry reuses the
        // deterministic task/run id; retain only that private resumable
        // envelope instead of wiping the cursor before the engine can resume.
        String resumableProgress = resumableProgress(run);
        run.setAnalysisRunId(request.getAnalysisRunId());
        run.setProjectId(request.getProjectId());
        run.setAuditTaskId(request.getTaskId());
        run.setRevision(request.getRevision());
        run.setEngine(engineCode);
        run.setRequestedEngine(defaultText(request != null ? request.getEngine() : null, engineCode));
        run.setEffectiveEngine(engineCode);
        run.setDegradedReason(null);
        run.setAuditSummaryJson(resumableProgress);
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
     * Persist an in-flight engine checkpoint.  This deliberately reuses the
     * existing JSON column so deployments using Hibernate's update strategy do
     * not need a destructive schema migration.  Terminal result writers still
     * replace the envelope through {@link #complete(AnalysisResult)}.
     */
    @Transactional
    public void saveAuditProgress(String analysisRunId, Map<String, Object> progress) {
        if (analysisRunId == null || analysisRunId.trim().isEmpty() || progress == null) {
            return;
        }
        AnalysisRun run = analysisRunRepository.findByAnalysisRunId(analysisRunId).orElse(null);
        if (run == null || run.getStatus() == AnalysisRun.RunStatus.COMPLETED
                || run.getStatus() == AnalysisRun.RunStatus.CANCELLED) {
            return;
        }
        run.setAuditSummaryJson(toJson(progress));
        analysisRunRepository.save(run);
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
                .auditSummary(publicAuditSummary(run.getAuditSummaryJson()))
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
        // The engine returns a public PARTIAL summary, while the in-flight
        // one-shot checkpoint stores private findings/summary data alongside
        // it.  Completing the ordinary task lifecycle must not overwrite that
        // private cursor; otherwise a retry would know the next offset but
        // lose findings already obtained from earlier pages.
        Map<String, Object> persistedSummary = mergeResumableProgress(
                run.getAuditSummaryJson(), result.getAuditSummary());
        run.setAuditSummaryJson(toJson(persistedSummary));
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
        // Keep a resumable shard envelope on failures/timeouts.  It is safe to
        // discard ordinary completed summaries, but losing the cursor here
        // would force a large no-tools scan to start from shard one.
        String resumableProgress = resumableProgress(run);
        run.setAuditSummaryJson(resumableProgress);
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

    @SuppressWarnings("unchecked")
    private Map<String, Object> fromJsonMap(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            return objectMapper.readValue(json, Map.class);
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    private Map<String, Object> publicAuditSummary(String json) {
        return redactPrivateCheckpoint(fromJsonMap(json));
    }

    /**
     * Drop the one-shot resume envelope from any API, Web or collect projection.
     * {@code checkpointFindings} and the nested {@code summary} snapshot stay in
     * {@code analysis_runs} until the cursor is no longer resumable.
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> redactPrivateCheckpoint(Map<String, Object> summary) {
        if (summary == null || !(summary.get("shardProgress") instanceof Map)) {
            return summary;
        }
        Map<String, Object> result = new LinkedHashMap<String, Object>(summary);
        Map<String, Object> shard = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) summary.get("shardProgress")).entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            String key = String.valueOf(entry.getKey());
            if (!"checkpointFindings".equals(key) && !"summary".equals(key)) {
                shard.put(key, entry.getValue());
            }
        }
        result.put("shardProgress", shard);
        return result;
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

    @SuppressWarnings("unchecked")
    private Map<String, Object> mergeResumableProgress(String previousJson,
                                                       Map<String, Object> currentSummary) {
        Map<String, Object> current = currentSummary == null
                ? null : new LinkedHashMap<String, Object>(currentSummary);
        if (current == null) {
            return null;
        }
        Object currentRaw = current.get("shardProgress");
        if (!(currentRaw instanceof Map)) {
            return current;
        }
        Map<String, Object> currentShard = new LinkedHashMap<String, Object>((Map<String, Object>) currentRaw);
        Object resumable = currentShard.get("resumable");
        if (!(resumable instanceof Boolean) || !((Boolean) resumable).booleanValue()) {
            return current;
        }
        Map<String, Object> previous = fromJsonMap(previousJson);
        if (previous == null || !(previous.get("shardProgress") instanceof Map)) {
            return current;
        }
        Map<?, ?> previousShard = (Map<?, ?>) previous.get("shardProgress");
        // These fields are intentionally private to the run envelope and are
        // not part of the Web contract.  Keep them only while the cursor is
        // resumable; the final non-resumable summary remains clean.
        for (String key : new String[]{"checkpointFindings", "summary", "artifactSha256"}) {
            if (previousShard.get(key) != null) {
                currentShard.put(key, previousShard.get(key));
            }
        }
        current.put("shardProgress", currentShard);
        return current;
    }

    @SuppressWarnings("unchecked")
    private String resumableProgress(AnalysisRun run) {
        if (run == null || run.getStatus() == AnalysisRun.RunStatus.CANCELLED
                || run.getAuditSummaryJson() == null) {
            return null;
        }
        try {
            Map<String, Object> value = objectMapper.readValue(run.getAuditSummaryJson(), Map.class);
            Object shard = value.get("shardProgress");
            if (!(shard instanceof Map)) {
                return null;
            }
            Object mode = ((Map<?, ?>) shard).get("mode");
            if (mode != null && !"ONE_SHOT".equals(String.valueOf(mode))) {
                return null;
            }
            // A PARTIAL AI_MEM result is stored as a terminal run for the
            // existing task lifecycle, but a bounded one-shot page can still
            // have more source candidates.  Preserve that cursor across a
            // retry; completed/non-resumable shard summaries are ordinary
            // historical results and must not be replayed.
            Object resumable = ((Map<?, ?>) shard).get("resumable");
            if (!(resumable instanceof Boolean) || !((Boolean) resumable).booleanValue()) {
                return null;
            }
            // Copy into a linked map to avoid retaining provider-specific map
            // implementations in a JPA-managed entity.
            return toJson(new LinkedHashMap<String, Object>(value));
        } catch (Exception ignored) {
            return null;
        }
    }
}
