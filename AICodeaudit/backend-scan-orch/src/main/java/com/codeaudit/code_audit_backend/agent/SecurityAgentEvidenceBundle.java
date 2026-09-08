package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;
import java.util.Map;

@Value
@Builder
public class SecurityAgentEvidenceBundle {
    String schemaVersion;
    String ruleVersion;
    String artifactSha256;
    String module;
    String ruleKey;
    String evidenceLevel;
    String signal;
    Integer line;
    List<Map<String, Object>> locations;
    Map<String, Object> facts;
    Map<String, Object> redaction;
    List<String> limitations;
}
