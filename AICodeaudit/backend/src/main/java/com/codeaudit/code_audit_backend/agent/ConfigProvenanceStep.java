package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class ConfigProvenanceStep {
    String sourcePath;
    String sourceType;
    String profile;
    Integer lineNumber;
    String valueDigest;
    Boolean winning;
    Boolean overridden;
}
