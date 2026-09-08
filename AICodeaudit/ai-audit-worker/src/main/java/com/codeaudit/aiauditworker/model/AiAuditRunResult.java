package com.codeaudit.aiauditworker.model;

/**
 * ai-audit 契约：GET /worker/v1/ai-audit/runs/{id}/result 的终态结果。
 * payload 为 CLI 原始产物（findings JSON），解析职责留在 backend（单一来源，零漂移）。
 * stdout 截断至 8KB 以约束传输体积。
 */
public record AiAuditRunResult(
        String analysisRunId,
        String state,
        Integer exitCode,
        String stdout,
        String payload,
        boolean timedOut,
        long durationMs,
        String analyzerVersion) {

    public static final String ANALYZER_VERSION = "ai-audit-shell/1";
}
