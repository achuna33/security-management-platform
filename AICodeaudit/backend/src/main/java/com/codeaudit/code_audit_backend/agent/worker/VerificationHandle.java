package com.codeaudit.code_audit_backend.agent.worker;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** security-agent verify 契约：POST /worker/v1/security-agent/runs 的提交响应。 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class VerificationHandle {
    private String runId;
    private String state;
    private String template;
}
