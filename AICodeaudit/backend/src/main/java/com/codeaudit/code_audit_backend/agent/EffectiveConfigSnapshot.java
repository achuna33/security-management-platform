package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;

@Value
@Builder
public class EffectiveConfigSnapshot {
    String resolverVersion;
    List<String> activeProfiles;
    List<String> sourcePaths;
    List<String> unresolvedReferences;
    List<String> limitations;
    List<EffectiveConfigEntry> entries;
}
