package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class SecurityAgentVerifyJob {
    Long id;
    String fingerprint;
    String module;
    String ruleKey;
    String ruleVersion;
    String queryKey;
    String queryVersion;
    String artifactSha256;
    String filePath;
    Integer lineNumber;
    String status;
}
