package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;

@Value
@Builder
public class SecurityAgentVerificationPlanResult {
    List<SecurityAgentCandidate> candidates;
    List<SecurityAgentVerifyJob> jobs;
    List<String> capabilityGaps;
    int verifiedCount;
    int disprovedCount;
    int inconclusiveCount;
    int errorCount;
}
