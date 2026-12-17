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

    /**
     * 目标阶段事件。{@code defectCurrent} 是<b>派发序号</b>而非完成数：并发下多个目标各自
     * 上报自己的序号（交错忽大忽小），批末补审轮还沿用主轮原序号——不能直接当进度展示，
     * 进度口径一律以 {@link #onCompleted} 为准。
     */
    void onProcessing(int defectCurrent, int defectTotal, Long defectId, String phase);

    default void onPathProcessing(int defectCurrent, int defectTotal, Long defectId, String phase,
                                  Long pathId, Integer pathIndex, Integer pathCount, String pathKeyHash) {
        onProcessing(defectCurrent, defectTotal, defectId, phase);
    }

    /**
     * 目标结算进度（完成数口径）：每有一个目标到达终态（已回写/跳过/失败）即上报一次，
     * {@code completed} 在同一批次内只增不减（熔断挂起等未审计目标不计完成）。
     * 批次确定总量后先上报一次 {@code (0, total)} 作为基线。
     */
    default void onCompleted(int completed, int total) {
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
