package com.codeaudit.code_audit_backend.audit.ai;

import java.util.Map;

/**
 * 批量 AI 审计进度与流式事件上报（SSE 等）。
 */
public interface HitDefectAuditProgressReporter {

    void onStart(String sessionId, String scene);

    void onStats(int total, Map<String, Long> byType);

    default void onStats(int total, Map<String, Long> byType, int defectTotal, int pathTotal) {
        onStats(total, byType);
    }

    void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase);

    default void onPathProcessing(int defectCurrent, int defectTotal, Long defectId, String phase,
                                  Long pathId, Integer pathIndex, Integer pathCount, String pathKeyHash) {
        onProcessing(defectCurrent, defectTotal, defectId, phase);
    }

    void onStreamEvent(Long activeDefectId, String event, String thinking, String answer);

    void onStreamThinkingStart(Long activeDefectId);

    void onStreamMessageComplete(Long activeDefectId);

    /**
     * 已向模型发送的原始 prompt（供前端悬停查看；可与对话区摘要不同）。
     */
    void onPromptSent(Long activeDefectId, String prompt);

    /**
     * Agent 工具调用事件（批次 SSE {@code tool} 事件源，供批量审计动态会话逐缺陷展示工具轨迹）。
     * 默认空实现：老链路（SSE 直连、单缺陷审计）不感知工具事件，不受影响。
     */
    default void onToolEvent(Long defectId, int turn, String toolName, long durationMs,
                             boolean success, Map<String, Object> extras) {
    }

    void onSaved(HitDefectAuditSavedPayload payload);

    default void onAggregateSaved(HitDefectAuditSavedPayload payload) {
        onSaved(payload);
    }

    void onSkipped(HitDefectAuditIssuePayload payload);

    void onFailed(HitDefectAuditIssuePayload payload);

    void onDone(HitDefectAuditBatchResult result);

    void onError(String message);

    boolean isCancelled();
}
