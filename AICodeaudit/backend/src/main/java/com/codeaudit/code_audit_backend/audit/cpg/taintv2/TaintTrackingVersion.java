package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

/**
 * 污点追踪引擎版本。
 */
public enum TaintTrackingVersion {
    V1,
    V2;

    public static TaintTrackingVersion fromConfig(String raw) {
        if (raw != null && "v2".equalsIgnoreCase(raw.trim())) {
            return V2;
        }
        return V1;
    }
}
