package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;
import java.util.Map;

@Value
@Builder
public class SecurityAgentVerifyResult {
    String fingerprint;
    String queryKey;
    String queryVersion;
    String status;
    String evidenceLevel;
    String reasonCode;
    String reason;
    Map<String, Object> facts;
    List<Map<String, Object>> path;
    List<String> limitations;
}
