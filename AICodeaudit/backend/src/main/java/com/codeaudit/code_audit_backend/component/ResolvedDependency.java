package com.codeaudit.code_audit_backend.component;

import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class ResolvedDependency {

    String ecosystem;
    String packageName;
    String version;
    String scope;
    String sourcePath;
    boolean direct;
    boolean versionResolved;
    String resolutionConfidence;
    String resolutionSource;

    public String dedupeKey() {
        return ecosystem + "|" + packageName + "|" + (version != null ? version : "");
    }
}
