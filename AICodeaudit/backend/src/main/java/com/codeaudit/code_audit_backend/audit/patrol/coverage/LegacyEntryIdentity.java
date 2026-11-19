package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import java.util.Map;
import java.util.TreeMap;

public final class LegacyEntryIdentity {
    public static final String VERSION = "legacy-observed-entry/1";

    private LegacyEntryIdentity() { }

    public static String key(EntryRecord entry) {
        if (entry == null) throw new IllegalArgumentException("LEGACY_ENTRY_REQUIRED");
        Map<String, Object> observed = new TreeMap<String, Object>();
        observed.put("version", VERSION); observed.put("logicalId", entry.getLogicalId());
        observed.put("file", entry.getFilePath()); observed.put("line", entry.getLine());
        observed.put("class", entry.getClassFqn()); observed.put("method", entry.getMethodName());
        observed.put("kind", entry.getEntryKind()); observed.put("framework", entry.getFramework());
        observed.put("language", entry.getLanguage()); observed.put("route", entry.getRoute());
        observed.put("httpMethod", entry.getHttpMethod()); observed.put("transport", entry.getTransportBinding());
        observed.put("mount", entry.getMountChain()); observed.put("controls", entry.getControlBindings());
        return "legacy-observed:" + AuditRunContext.digest(observed);
    }

    public static String assemblyScope(EntryRecord entry) {
        Map<String, Object> scope = new TreeMap<String, Object>();
        Map<String, Object> transport = new TreeMap<String, Object>(entry.getTransportBinding());
        transport.remove("route"); transport.remove("httpMethod");
        scope.put("transport", transport); scope.put("mount", entry.getMountChain());
        return AuditRunContext.digest(scope);
    }
}
