package com.codeaudit.aiauditworker.model;

/** ai-audit 契约：POST /worker/v1/ai-audit/runs 的提交响应。 */
public record AiAuditRunHandle(String analysisRunId, String state) {
}
