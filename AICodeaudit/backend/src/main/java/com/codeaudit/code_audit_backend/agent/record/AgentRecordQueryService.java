package com.codeaudit.code_audit_backend.agent.record;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentAuthorizationService;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;

import javax.persistence.criteria.Predicate;
import java.util.*;
import java.util.stream.Collectors;

/** Read projections only: never starts a run or resumes a conversation. */
@Service
@Transactional(readOnly = true)
public class AgentRecordQueryService {
    private final AnalysisRunRepository runs;
    private final AgentExecutionEventRepository events;
    private final AiChatSessionRepository sessions;
    private final AiChatMessageRepository messages;
    private final AgentRecordSanitizer sanitizer;
    private final SecurityAgentAuthorizationService authorizationService;

    /** Production constructor. */
    @Autowired
    public AgentRecordQueryService(AnalysisRunRepository runs,
                                   AgentExecutionEventRepository events,
                                   AiChatSessionRepository sessions,
                                   AiChatMessageRepository messages,
                                   AgentRecordSanitizer sanitizer,
                                   SecurityAgentAuthorizationService authorizationService) {
        this.runs = runs;
        this.events = events;
        this.sessions = sessions;
        this.messages = messages;
        this.sanitizer = sanitizer;
        this.authorizationService = authorizationService;
    }

    /** Compatibility constructor retained for direct/unit callers. */
    public AgentRecordQueryService(AnalysisRunRepository runs,
                                   AgentExecutionEventRepository events,
                                   AiChatSessionRepository sessions,
                                   AiChatMessageRepository messages,
                                   AgentRecordSanitizer sanitizer) {
        this(runs, events, sessions, messages, sanitizer, null);
    }

    public Map<String, Object> listRuns(Long projectId, Long taskId, String status, int page, int size) {
        requireListScope(projectId);
        AnalysisRun.RunStatus runStatus = parseRunStatus(status);
        Specification<AnalysisRun> spec = (root, query, cb) -> {
            List<Predicate> filters = new ArrayList<>();
            filters.add(cb.or(cb.equal(root.get("requestedEngine"), "AI_MEM"),
                    cb.equal(root.get("engine"), "AI_MEM"), cb.like(root.get("engine"), "AI_MEM+%"),
                    cb.equal(root.get("effectiveEngine"), "AI_MEM"), cb.like(root.get("effectiveEngine"), "AI_MEM+%")));
            if (projectId != null) filters.add(cb.equal(root.get("projectId"), projectId));
            if (taskId != null) filters.add(cb.equal(root.get("auditTaskId"), taskId));
            if (runStatus != null) filters.add(cb.equal(root.get("status"), runStatus));
            return cb.and(filters.toArray(new Predicate[0]));
        };
        Page<AnalysisRun> found = runs.findAll(spec, pageable(page, size, "createdAt", false));
        List<String> ids = found.getContent().stream().map(AnalysisRun::getAnalysisRunId).collect(Collectors.toList());
        Set<String> recorded = ids.isEmpty() ? Collections.emptySet() : new HashSet<>(events.findRecordedRunIds(ids));
        Map<String, String> models = runModels(ids);
        return page(found.map(run -> runView(run, recorded.contains(run.getAnalysisRunId()), models.get(run.getAnalysisRunId()))));
    }

    /**
     * PR-5（黑板对接）：AI_MEM 扫描运行的执行黑板——agent_execution_events
     * （RUN_START 与 MODEL、TOOL、RUN_END 各类事件）组装为相位脊柱 + 工具步骤 + token 统计。
     */
    public Map<String, Object> execution(String runId) {
        return execution(runId, null);
    }

    /** 带项目范围的重载：非超级管理员须显式给出 run 所属项目（TODO-241 / OPS-13，口径同 getRun / listEvents）。 */
    public Map<String, Object> execution(String runId, Long projectId) {
        AnalysisRun run = requireRun(runId);
        requireResourceScope(projectId, run.getProjectId());
        List<AgentExecutionEvent> rows = events.findByRunIdOrderByIdAsc(run.getAnalysisRunId());
        List<Map<String, Object>> steps = new ArrayList<>();
        Map<String, Object> stats = new LinkedHashMap<>();

        boolean hasAny = !rows.isEmpty();
        boolean runEnded = false;
        boolean runFailed = false;
        boolean runCancelled = false;
        int turns = 0;
        int toolCalls = 0;
        long tokensIn = 0;
        long tokensOut = 0;
        long durationMs = 0;
        Map<String, long[]> toolAgg = new LinkedHashMap<>();
        for (AgentExecutionEvent row : rows) {
            String type = row.getEventType();
            if ("MODEL_RESPONSE".equals(type)) {
                turns++;
                com.alibaba.fastjson2.JSONObject payload = parsePayload(row.getPayloadJson());
                if (payload != null) {
                    tokensIn += payload.getLongValue("promptTokens");
                    tokensOut += payload.getLongValue("completionTokens");
                }
            } else if ("TOOL_RESULT".equals(type)) {
                toolCalls++;
                String name = row.getToolName() != null ? row.getToolName() : "unknown";
                long ms = row.getDurationMs() != null ? row.getDurationMs() : 0;
                boolean failed = "FAILED".equals(row.getStatus());
                long[] agg = toolAgg.computeIfAbsent(name, k -> new long[]{0, 0, 0});
                agg[0]++;
                agg[1] += ms;
                if (failed) {
                    agg[2]++;
                }
                durationMs += ms;
            } else if ("RUN_END".equals(type)) {
                runEnded = true;
                String status = row.getStatus();
                runFailed = "FAILED".equals(status) || "INCOMPLETE".equals(status);
                runCancelled = "CANCELLED".equals(status);
                if (row.getDurationMs() != null) {
                    durationMs = row.getDurationMs();
                }
            }
        }

        steps.add(step("prepare", hasAny ? "done" : "pending", null));
        steps.add(step("workflow_sync", hasAny ? "done" : "pending", null));
        String llmStatus = !hasAny ? "pending"
                : runEnded ? (runFailed ? "error" : "done")
                : "active";
        steps.add(step("llm", llmStatus, turns > 0 ? turns + " 轮" : null));
        for (Map.Entry<String, long[]> e : toolAgg.entrySet()) {
            long[] agg = e.getValue();
            steps.add(step("tool:" + e.getKey(),
                    agg[2] > 0 && agg[0] == agg[2] ? "error" : "done",
                    agg[0] > 1 ? "×" + agg[0] : null));
        }
        steps.add(step("complete",
                !runEnded ? "pending" : runCancelled ? "skipped" : runFailed ? "error" : "done", null));

        stats.put("llmCalls", turns);
        stats.put("toolCalls", toolCalls);
        stats.put("tokensIn", tokensIn);
        stats.put("tokensOut", tokensOut);
        stats.put("durationMs", durationMs);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("steps", steps);
        body.put("stats", stats);
        return body;
    }

    private static com.alibaba.fastjson2.JSONObject parsePayload(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            return com.alibaba.fastjson2.JSON.parseObject(json);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static Map<String, Object> step(String key, String status, String detail) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("key", key);
        map.put("status", status);
        map.put("durationMs", 0L);
        if (detail != null) {
            map.put("detail", detail);
        }
        return map;
    }

    public Map<String, Object> getRun(String runId) {
        AnalysisRun run = requireRun(runId);
        requireResourceScope(null, run.getProjectId());
        List<String> ids = Collections.singletonList(run.getAnalysisRunId());
        return runView(run, !events.findRecordedRunIds(ids).isEmpty(), runModels(ids).get(run.getAnalysisRunId()));
    }

    public Map<String, Object> getRun(String runId, Long projectId) {
        AnalysisRun run = requireRun(runId);
        requireResourceScope(projectId, run.getProjectId());
        List<String> ids = Collections.singletonList(run.getAnalysisRunId());
        return runView(run, !events.findRecordedRunIds(ids).isEmpty(), runModels(ids).get(run.getAnalysisRunId()));
    }

    public Map<String, Object> listEvents(String runId, String eventType, int page, int size) {
        AnalysisRun run = requireRun(runId);
        requireResourceScope(null, run.getProjectId());
        Pageable pageable = pageable(page, size, "id", true);
        Page<AgentExecutionEvent> found = StringUtils.hasText(eventType)
                ? events.findByRunIdAndProjectIdAndEventType(run.getAnalysisRunId(), run.getProjectId(),
                        eventType.trim().toUpperCase(Locale.ROOT), pageable)
                : events.findByRunIdAndProjectId(run.getAnalysisRunId(), run.getProjectId(), pageable);
        return page(found.map(this::eventView));
    }

    public Map<String, Object> listEvents(String runId, Long projectId, String eventType, int page, int size) {
        AnalysisRun run = requireRun(runId);
        requireResourceScope(projectId, run.getProjectId());
        Pageable pageable = pageable(page, size, "id", true);
        Page<AgentExecutionEvent> found = StringUtils.hasText(eventType)
                ? events.findByRunIdAndProjectIdAndEventType(run.getAnalysisRunId(), run.getProjectId(),
                        eventType.trim().toUpperCase(Locale.ROOT), pageable)
                : events.findByRunIdAndProjectId(run.getAnalysisRunId(), run.getProjectId(), pageable);
        return page(found.map(this::eventView));
    }

    public Map<String, Object> listSessions(Long projectId, String scene, String status, int page, int size) {
        requireListScope(projectId);
        Specification<AiChatSession> spec = (root, query, cb) -> {
            List<Predicate> filters = new ArrayList<>();
            if (projectId != null) filters.add(cb.equal(root.get("projectId"), projectId));
            if (StringUtils.hasText(scene)) {
                String value = scene.trim();
                if ("defect_audit".equals(value)) {
                    filters.add(cb.or(cb.equal(root.get("scene"), value), cb.like(root.get("scene"), "defect_audit:%")));
                } else {
                    filters.add(cb.equal(root.get("scene"), value));
                }
            }
            if (StringUtils.hasText(status)) filters.add(cb.equal(root.get("status"), status.trim()));
            return cb.and(filters.toArray(new Predicate[0]));
        };
        return page(sessions.findAll(spec, pageable(page, size, "lastMessageAt", false)).map(this::sessionView));
    }

    public Map<String, Object> getSession(Long id) {
        AiChatSession session = requireSession(id);
        requireResourceScope(null, session.getProjectId());
        return sessionView(session);
    }

    public Map<String, Object> getSession(Long id, Long projectId) {
        AiChatSession session = requireSession(id);
        requireResourceScope(projectId, session.getProjectId());
        return sessionView(session);
    }

    public Map<String, Object> listMessages(Long id, int page, int size) {
        AiChatSession session = requireSession(id);
        requireResourceScope(null, session.getProjectId());
        return page(messages.findBySessionId(id, pageable(page, size, "messageTime", true)).map(this::messageView));
    }

    public Map<String, Object> listMessages(Long id, Long projectId, int page, int size) {
        AiChatSession session = requireSession(id);
        requireResourceScope(projectId, session.getProjectId());
        return page(messages.findBySessionId(id, pageable(page, size, "messageTime", true)).map(this::messageView));
    }

    private void requireListScope(Long projectId) {
        if (authorizationService == null) {
            return;
        }
        if (projectId == null) {
            if (!authorizationService.isSuperAdmin(SecurityContextHolder.getContext().getAuthentication())) {
                throw new AccessDeniedException("projectId is required for project-scoped records");
            }
            return;
        }
        if (!authorizationService.canViewEvidence(projectId,
                SecurityContextHolder.getContext().getAuthentication())) {
            throw new AccessDeniedException("没有查看该项目 Agent 记录的权限");
        }
    }

    private void requireResourceScope(Long requestedProjectId, Long actualProjectId) {
        if (authorizationService == null) {
            return;
        }
        if (requestedProjectId == null) {
            if (!authorizationService.isSuperAdmin(SecurityContextHolder.getContext().getAuthentication())) {
                throw new AccessDeniedException("projectId is required for project-scoped records");
            }
            return;
        }
        if (!requestedProjectId.equals(actualProjectId)) {
            // Do not disclose whether a run/session exists in another project.
            throw new AppException(ErrorCode.NOT_FOUND, "Agent 记录不存在");
        }
        if (!authorizationService.canViewEvidence(requestedProjectId,
                SecurityContextHolder.getContext().getAuthentication())) {
            throw new AccessDeniedException("没有查看该项目 Agent 记录的权限");
        }
    }

    private AnalysisRun requireRun(String runId) {
        AnalysisRun run = runs.findByAnalysisRunId(runId).orElse(null);
        if (run == null || (!aiMem(run.getEngine()) && !aiMem(run.getRequestedEngine()) && !aiMem(run.getEffectiveEngine()))) {
            throw new AppException(ErrorCode.NOT_FOUND, "Agent 扫描记录不存在");
        }
        return run;
    }

    private AiChatSession requireSession(Long id) {
        return sessions.findById(id).orElseThrow(() -> new AppException(ErrorCode.NOT_FOUND, "历史会话不存在"));
    }

    private boolean aiMem(String engine) {
        return "AI_MEM".equals(engine) || (engine != null && engine.startsWith("AI_MEM+"));
    }

    private AnalysisRun.RunStatus parseRunStatus(String status) {
        if (!StringUtils.hasText(status)) return null;
        try {
            return AnalysisRun.RunStatus.valueOf(status.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("无效的 Agent 运行状态");
        }
    }

    private Map<String, String> runModels(List<String> ids) {
        Map<String, String> result = new HashMap<>();
        if (!ids.isEmpty()) {
            for (Object[] row : events.findRunModels(ids)) {
                result.put((String) row[0], sanitizer.text((String) row[1]));
            }
        }
        return result;
    }

    private Map<String, Object> runView(AnalysisRun run, boolean recorded, String model) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("runId", run.getAnalysisRunId());
        view.put("recordType", "CODE_SCAN");
        view.put("projectId", run.getProjectId());
        view.put("taskId", run.getAuditTaskId());
        view.put("engine", run.getEffectiveEngine() != null ? run.getEffectiveEngine() : run.getEngine());
        view.put("model", model);
        view.put("status", run.getStatus());
        view.put("revision", sanitizer.text(run.getRevision()));
        view.put("startedAt", run.getStartedAt());
        view.put("completedAt", run.getCompletedAt());
        view.put("createdAt", run.getCreatedAt());
        view.put("errorMessage", sanitizer.text(run.getErrorMessage()));
        view.put("metrics", metrics(run.getMetricsJson()));
        view.put("recordingAvailable", recorded);
        view.put("recordingMessage", recorded ? null : "此运行没有保存详细执行记录；详细记录从功能启用后的扫描开始提供");
        return view;
    }

    private Map<String, Object> metrics(String json) {
        Map<String, Object> result = new LinkedHashMap<>();
        JsonNode node = sanitizer.parse(json).value;
        for (String name : Arrays.asList("elapsedMs", "ruleGroupCount", "candidateFindingCount", "persistedFindingCount",
                "failedFileCount", "failedRuleCount", "timedOutStageCount", "truncatedResultCount", "persistenceFailureCount")) {
            if (node.has(name) && node.get(name).isNumber()) result.put(name, node.get(name).numberValue());
        }
        Map<String, Object> stage = new LinkedHashMap<>();
        JsonNode stageNode = node.path("stageMetrics");
        for (String name : Arrays.asList("promptTokens", "completionTokens", "totalTokens", "maxTokensPerRun", "tokensUnknown")) {
            if (stageNode.path(name).isNumber()) stage.put(name, stageNode.get(name).numberValue());
            else if (stageNode.path(name).isBoolean()) stage.put(name, stageNode.get(name).booleanValue());
        }
        result.put("stageMetrics", stage);
        return result;
    }

    private Map<String, Object> eventView(AgentExecutionEvent event) {
        AgentRecordSanitizer.Sanitized payload = sanitizer.parse(event.getPayloadJson());
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("id", event.getId());
        view.put("runId", event.getRunId());
        view.put("projectId", event.getProjectId());
        view.put("taskId", event.getTaskId());
        view.put("eventType", event.getEventType());
        view.put("status", event.getStatus());
        view.put("turn", event.getTurn());
        view.put("role", event.getRole());
        view.put("toolCallId", sanitizer.text(event.getToolCallId()));
        view.put("toolName", sanitizer.text(event.getToolName()));
        view.put("model", sanitizer.text(event.getModel()));
        view.put("durationMs", event.getDurationMs());
        view.put("createdAt", event.getCreatedAt());
        view.put("payload", payload.value);
        view.put("truncated", event.isTruncated() || payload.truncated);
        return view;
    }

    private Map<String, Object> sessionView(AiChatSession session) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("sessionId", session.getId());
        view.put("recordType", session.getScene() != null && session.getScene().startsWith("defect_audit") ? "DEFECT_REVIEW" : "CHAT");
        view.put("projectId", session.getProjectId());
        view.put("systemId", session.getSystemId());
        view.put("userId", sanitizer.text(session.getUserId()));
        view.put("scene", sanitizer.text(session.getScene()));
        view.put("provider", sanitizer.text(session.getProvider()));
        view.put("status", session.getStatus());
        view.put("lastMessageAt", session.getLastMessageAt());
        view.put("createdAt", session.getCreateTime());
        return view;
    }

    private Map<String, Object> messageView(AiChatMessage message) {
        Map<String, Object> view = new LinkedHashMap<>();
        AgentRecordSanitizer.Sanitized snapshot = sanitizer.parse(message.getModelSnapshotJson());
        AgentRecordSanitizer.Sanitized context = sanitizer.parse(message.getContextMetadataJson());
        view.put("id", message.getId());
        view.put("sessionId", message.getSessionId());
        view.put("role", message.getRole());
        view.put("category", message.getCategory());
        view.put("content", sanitizer.text(message.getContent()));
        view.put("thinking", sanitizer.text(message.getThinking()));
        view.put("modelSnapshot", snapshot.value);
        view.put("contextMetadata", context.value);
        view.put("timestamp", message.getMessageTime());
        view.put("truncated", snapshot.truncated || context.truncated
                || (message.getContent() != null && message.getContent().length() > AgentRecordSanitizer.MAX_TEXT)
                || (message.getThinking() != null && message.getThinking().length() > AgentRecordSanitizer.MAX_TEXT));
        return view;
    }

    private Pageable pageable(int page, int size, String sort, boolean ascending) {
        Sort.Direction direction = ascending ? Sort.Direction.ASC : Sort.Direction.DESC;
        Sort order = "id".equals(sort) ? Sort.by(direction, "id") : Sort.by(direction, sort, "id");
        return PageRequest.of(Math.max(0, page), Math.max(1, Math.min(100, size)), order);
    }

    private Map<String, Object> page(Page<?> values) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("content", values.getContent());
        response.put("totalElements", values.getTotalElements());
        response.put("totalPages", values.getTotalPages());
        response.put("currentPage", values.getNumber());
        response.put("size", values.getSize());
        return response;
    }
}
