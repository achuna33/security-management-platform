package com.codeaudit.code_audit_backend.agent.worker;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** security-agent verify 契约：POST /worker/v1/security-agent/verify 与 /runs 的提交载荷。 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class VerifyRequest {
    private Long projectId;
    private Long runId;
    private Long auditTaskId;
    private String artifactPath;
    private String artifactSha256;
    private VerifyCandidate candidate;
}
