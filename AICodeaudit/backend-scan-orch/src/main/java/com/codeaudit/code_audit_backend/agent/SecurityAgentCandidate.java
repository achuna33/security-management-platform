package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class SecurityAgentCandidate {
    String module;
    String ruleKey;
    String ruleVersion;
    String fingerprint;
    String title;
    String severity;
    String filePath;
    Integer lineNumber;
    Double confidence;
    String evidenceLevel;
    String verificationStatus;
    String description;
    String recommendation;
    String evidenceJson;
}
