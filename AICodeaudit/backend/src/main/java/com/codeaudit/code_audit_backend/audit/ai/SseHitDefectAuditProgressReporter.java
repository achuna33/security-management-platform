package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.common.error.ErrorCode;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 将批量 AI 审计进度映射为 SSE 事件。
 */
public class SseHitDefectAuditProgressReporter implements HitDefectAuditProgressReporter {

    private final SseEmitter emitter;
    private final AtomicBoolean cancelled;
    /** 批次会话 ID（onStart 记录，作为终止事件 requestId 的日志关联源） */
    private volatile String sessionId;

    public SseHitDefectAuditProgressReporter(SseEmitter emitter, AtomicBoolean cancelled) {
        this.emitter = emitter;
        this.cancelled = cancelled;
    }

    @Override
    public void onStart(String sessionId, String scene) {
        this.sessionId = sessionId;
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("message", "开始获取漏洞数据");
        data.put("sessionId", sessionId);
        data.put("scene", scene);
        send("start", data);
    }

    @Override
    public void onStats(int total, Map<String, Long> byType) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("total", total);
        data.put("byType", byType);
        send("stats", data);
    }

    @Override
    public void onStats(int total, Map<String, Long> byType, int defectTotal, int pathTotal) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("total", total);
        data.put("byType", byType);
        data.put("defectTotal", defectTotal);
        data.put("pathTotal", pathTotal);
        send("stats", data);
    }

    @Override
    public void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("current", defectCurrent);
        data.put("total", defectTotal);
        data.put("defectId", defectId);
        data.put("phase", phase);
        send("processing", data);
    }

    @Override
    public void onPathProcessing(int defectCurrent, int defectTotal, Long defectId, String phase,
                                 Long pathId, Integer pathIndex, Integer pathCount, String pathKeyHash) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("current", defectCurrent);
        data.put("total", defectTotal);
        data.put("defectId", defectId);
        data.put("phase", phase);
        data.put("pathId", pathId);
        data.put("pathIndex", pathIndex);
        data.put("pathCount", pathCount);
        data.put("pathKeyHash", pathKeyHash);
        send("processing", data);
    }

    /** 结算进度（完成数口径）：前端进度条以此为准，processing.current 只是派发序号。 */
    @Override
    public void onCompleted(int completed, int total) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("completed", completed);
        data.put("total", total);
        send("completed", data);
    }

    @Override
    public void onStreamEvent(Long activeDefectId, String event, String thinking, String answer) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("event", event);
        data.put("activeDefectId", activeDefectId);
        data.put("thinking", thinking != null ? thinking : "");
        data.put("answer", answer != null ? answer : "");
        send("message", data);
    }

    @Override
    public void onStreamThinkingStart(Long activeDefectId) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("event", "thinking_start");
        data.put("activeDefectId", activeDefectId);
        send("message", data);
    }

    /** 批量审计动态会话的工具轨迹帧：extras 先铺底，标准键强制覆盖（模型侧不可伪造）。 */
    @Override
    public void onToolEvent(Long defectId, int turn, String toolName, long durationMs,
                            boolean success, Map<String, Object> extras) {
        Map<String, Object> data = new java.util.HashMap<>();
        if (extras != null && !extras.isEmpty()) {
            data.putAll(extras);
        }
        data.put("defectId", defectId);
        data.put("activeDefectId", defectId);
        data.put("turn", turn);
        data.put("toolName", toolName);
        data.put("tool", toolName);
        data.put("durationMs", durationMs);
        data.put("success", success);
        send("tool", data);
    }

    @Override
    public void onStreamMessageComplete(Long activeDefectId) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("event", "message_complete");
        data.put("activeDefectId", activeDefectId);
        send("message", data);
    }

    private static final int MAX_PROMPT_SSE_CHARS = 80000;

    @Override
    public void onPromptSent(Long activeDefectId, String prompt) {
        if (prompt == null || prompt.trim().isEmpty()) {
            return;
        }
        String text = prompt;
        if (text.length() > MAX_PROMPT_SSE_CHARS) {
            text = text.substring(0, MAX_PROMPT_SSE_CHARS)
                    + "\n\n...[提示词过长，已截断展示；完整内容见对话历史]...";
        }
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("defectId", activeDefectId);
        data.put("activeDefectId", activeDefectId);
        data.put("prompt", text);
        send("prompt", data);
    }

    @Override
    public void onSaved(HitDefectAuditSavedPayload payload) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("defectId", payload.getDefectId());
        data.put("pathId", payload.getPathId());
        data.put("pathIndex", payload.getPathIndex());
        data.put("pathCount", payload.getPathCount());
        data.put("pathKeyHash", payload.getPathKeyHash());
        data.put("status", payload.getStatus());
        data.put("isVulnerable", payload.getAiAuditConclusion());
        data.put("aiAuditConclusion", payload.getAiAuditConclusion());
        data.put("aiAuditResult", payload.getAiAuditResult());
        data.put("defect", payload.getDefect());
        data.put("modelSnapshot", payload.getModelSnapshot());
        if (payload.getPathId() != null && payload.getDefect() == null) {
            send("ai_audit_path_saved", data);
            return;
        }
        send("ai_audit_saved", data);
    }

    @Override
    public void onAggregateSaved(HitDefectAuditSavedPayload payload) {
        onSaved(payload);
    }

    @Override
    public void onSkipped(HitDefectAuditIssuePayload payload) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("defectId", payload.getDefectId());
        data.put("pathId", payload.getPathId());
        data.put("pathIndex", payload.getPathIndex());
        data.put("pathCount", payload.getPathCount());
        data.put("pathKeyHash", payload.getPathKeyHash());
        data.put("status", payload.getStatus());
        data.put("code", payload.getCode());
        data.put("reasonCode", payload.getCode());
        data.put("reason", payload.getMessage());
        data.put("message", payload.getMessage());
        data.put("modelSnapshot", payload.getModelSnapshot());
        send("skipped", data);
    }

    @Override
    public void onFailed(HitDefectAuditIssuePayload payload) {
        send("failed", failedEventData(payload, sessionId));
    }

    /**
     * §7.8 终止事件契约：failed 事件负载在既有字段之上补 success/errorCode/retryable/requestId。
     * 提取为可测静态方法，保证 SKILL/DIFY 两条链路的失败终止事件形状一致。
     */
    static Map<String, Object> failedEventData(HitDefectAuditIssuePayload payload, String sessionId) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("defectId", payload.getDefectId());
        data.put("pathId", payload.getPathId());
        data.put("pathIndex", payload.getPathIndex());
        data.put("pathCount", payload.getPathCount());
        data.put("pathKeyHash", payload.getPathKeyHash());
        data.put("status", payload.getStatus());
        data.put("code", payload.getCode());
        data.put("reasonCode", payload.getCode());
        data.put("error", payload.getMessage());
        data.put("message", payload.getMessage());
        data.put("modelSnapshot", payload.getModelSnapshot());
        data.put("success", false);
        data.put("errorCode", payload.getCode());
        data.put("retryable", isRetryableErrorCode(payload.getCode()));
        data.put("requestId", buildRequestId(sessionId, payload.getDefectId()));
        return data;
    }

    /** 可重试判定：委托 {@link ErrorCode#isRetryableWire(String)}（与枚举 / HTTP_### 规则一致）。 */
    static boolean isRetryableErrorCode(String errorCode) {
        return ErrorCode.isRetryableWire(errorCode);
    }

    /** requestId：批次会话 ID（与 BATCH_START 日志关联），缺省时生成短 UUID。 */
    private static String buildRequestId(String sessionId, Long defectId) {
        if (sessionId != null && !sessionId.trim().isEmpty()) {
            return defectId != null ? sessionId + "#" + defectId : sessionId;
        }
        return java.util.UUID.randomUUID().toString().substring(0, 8);
    }

    @Override
    public void onDone(HitDefectAuditBatchResult result) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("defects", result.getDefects());
        data.put("sessionId", result.getSessionId());
        data.put("total", result.getTotal());
        data.put("processed", result.getProcessed());
        data.put("skippedCount", result.getSkippedCount());
        data.put("failedCount", result.getFailedCount());
        data.put("chainNodesProcessed", result.getChainNodesProcessed());
        data.put("reauditRounds", result.getReauditRounds());
        data.put("rateLimitRecovered", result.getRateLimitRecovered());
        data.put("streamErrorRecovered", result.getStreamErrorRecovered());
        data.put("status", result.getStatus());
        // 未完成原因随终态一起下发：本方法随后即关流，调用方紧跟着发的 error 事件到不了页面
        if (result.getReason() != null) {
            data.put("reason", result.getReason());
        }
        send("audit_done", data);
        try {
            emitter.complete();
        } catch (Exception ignored) {
        }
    }

    @Override
    public void onError(String message) {
        Map<String, Object> data = new java.util.HashMap<String, Object>(
                com.codeaudit.common.error.ErrorResponses.toHttpBody(
                        com.codeaudit.common.error.ErrorCode.INTERNAL_ERROR, message, null));
        // SSE error 事件保留旧字段 error=文案，便于存量前端
        data.put("error", data.get("message"));
        send("error", data);
        try {
            emitter.complete();
        } catch (Exception ignored) {
        }
    }

    @Override
    public boolean isCancelled() {
        return cancelled != null && cancelled.get();
    }

    private synchronized void send(String eventName, Map<String, Object> data) {
        try {
            emitter.send(SseEmitter.event().name(eventName).data(data));
        } catch (Exception e) {
            // client disconnected
        }
    }
}
