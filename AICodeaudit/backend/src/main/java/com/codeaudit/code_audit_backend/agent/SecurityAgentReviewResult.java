package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;

@Value
@Builder
public class SecurityAgentReviewResult {
    List<SecurityAgentCandidate> candidates;
    List<SecurityAgentReviewDecision> decisions;
    List<String> capabilityGaps;
    String summary;
}
