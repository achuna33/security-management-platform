package com.codeaudit.aiauditworker.model;

/** ai-audit 契约：GET /worker/v1/ai-audit/runs/{id} 的轮询状态。 */
public record AiAuditRunStatus(
        String analysisRunId,
        String state,
        int progressPercent,
        String stage,
        String message,
        String submittedAt,
        String startedAt,
        String completedAt) {
}
