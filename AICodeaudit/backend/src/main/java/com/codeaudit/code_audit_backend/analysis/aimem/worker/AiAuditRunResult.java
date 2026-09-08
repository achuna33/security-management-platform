package com.codeaudit.code_audit_backend.analysis.aimem.worker;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** ai-audit 契约：终态结果（payload 为 CLI 原始产物，解析留在 backend）。 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class AiAuditRunResult {
    private String analysisRunId;
    private String state;
    private Integer exitCode;
    private String stdout;
    private String payload;
    private Boolean timedOut;
    private Long durationMs;
    private String analyzerVersion;
}
