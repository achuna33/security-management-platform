package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.util.LinkedHashMap;
import java.util.Map;

public final class AuditWorkerFacts {
    public static final String BUSINESS_FACTS = "businessRelationFacts";
    private AuditWorkerFacts() { }

    public static Map<String, Object> combine(Map<String, Object> callGraph, Map<String, Object> businessFacts) {
        Map<String, Object> combined = new LinkedHashMap<String, Object>();
        if (callGraph != null) combined.putAll(callGraph);
        combined.remove("_snapshotSourceBinding");
        combined.remove(BUSINESS_FACTS);
        if (businessFacts != null) combined.put(BUSINESS_FACTS, businessFacts);
        return combined;
    }
}
