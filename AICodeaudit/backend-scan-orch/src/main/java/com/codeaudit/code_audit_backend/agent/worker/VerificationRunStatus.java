package com.codeaudit.code_audit_backend.agent.worker;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** security-agent verify 契约：GET /worker/v1/security-agent/runs/{runId} 的轮询状态。 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class VerificationRunStatus {
    private String runId;
    private String state;
    private int progressPercent;
    private String stage;
    private String message;
    private String submittedAt;
    private String startedAt;
    private String completedAt;
    private String workspacePath;
}
