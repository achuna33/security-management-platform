package com.codeaudit.code_audit_backend.analysis.aimem.worker;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** ai-audit 契约：轮询状态。 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class AiAuditRunStatus {
    private String analysisRunId;
    private String state;
    private Integer progressPercent;
    private String stage;
    private String message;
    private String submittedAt;
    private String startedAt;
    private String completedAt;
}
