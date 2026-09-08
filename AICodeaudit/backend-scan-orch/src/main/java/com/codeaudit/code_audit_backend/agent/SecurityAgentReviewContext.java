package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;

@Value
@Builder
public class SecurityAgentReviewContext {
    Long runId;
    Long projectId;
    Long auditTaskId;
    String runMode;
    List<SecurityAgentCandidate> candidates;
}
