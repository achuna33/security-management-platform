package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class SecurityAgentReviewDecision {
    String fingerprint;
    String status;
    String reasonCode;
    String reason;
    Double confidence;
}
