package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;

@Value
@Builder
public class EffectiveConfigEntry {
    String keyPath;
    String effectiveValue;
    String effectiveValueClass;
    String effectiveValueDigest;
    String sourcePath;
    String sourceType;
    String profile;
    Integer lineNumber;
    Boolean profileMatched;
    Boolean secret;
    List<ConfigProvenanceStep> provenance;
    List<String> unresolvedReferences;
}
