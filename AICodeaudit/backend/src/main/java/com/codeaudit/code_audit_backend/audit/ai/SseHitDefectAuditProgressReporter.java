package com.codeaudit.code_audit_backend.audit.ai;

import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 将批量 AI 审计进度映射为 SSE 事件。
 */
public class SseHitDefectAuditProgressReporter implements HitDefectAuditProgressReporter {

    private final SseEmitter emitter;
    private final AtomicBoolean cancelled;

    public SseHitDefectAuditProgressReporter(SseEmitter emitter, AtomicBoolean cancelled) {
        this.emitter = emitter;
        this.cancelled = cancelled;
    }

    @Override
    public void onStart(String sessionId, String scene) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("message", "开始获取缺陷数据");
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
    public void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("current", defectCurrent);
        data.put("total", defectTotal);
        data.put("defectId", defectId);
        data.put("phase", phase);
        send("processing", data);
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
        data.put("status", payload.getStatus());
        data.put("isVulnerable", payload.getAiAuditConclusion());
        data.put("aiAuditConclusion", payload.getAiAuditConclusion());
        data.put("aiAuditResult", payload.getAiAuditResult());
        data.put("defect", payload.getDefect());
        data.put("modelSnapshot", payload.getModelSnapshot());
        send("ai_audit_saved", data);
    }

    @Override
    public void onSkipped(HitDefectAuditIssuePayload payload) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("defectId", payload.getDefectId());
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
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("defectId", payload.getDefectId());
        data.put("status", payload.getStatus());
        data.put("code", payload.getCode());
        data.put("reasonCode", payload.getCode());
        data.put("error", payload.getMessage());
        data.put("message", payload.getMessage());
        data.put("modelSnapshot", payload.getModelSnapshot());
        send("failed", data);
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
        data.put("status", result.getStatus());
        send("audit_done", data);
        try {
            emitter.complete();
        } catch (Exception ignored) {
        }
    }

    @Override
    public void onError(String message) {
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("error", message);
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
