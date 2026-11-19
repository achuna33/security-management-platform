package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import lombok.Data;
import java.util.*;

@Data
public class EntryVariant {
    private String entryKey;
    private Long snapshotId;
    private String handlerRef;
    private String logicalId;
    private String sourceFile;
    private int startLine;
    private String entryKind;
    private String language;
    private String framework;
    private Map<String, Object> transportBinding = new TreeMap<String, Object>();
    private List<Map<String, Object>> mountChain = new ArrayList<Map<String, Object>>();
    private List<Map<String, Object>> controlBindings = new ArrayList<Map<String, Object>>();
    private List<String> provenance = new ArrayList<String>();
    private String resolution;
    private EntryRecord legacyEntry;

    public static EntryVariant from(Long snapshotId, EntryRecord entry) {
        EntryVariant variant = new EntryVariant();
        variant.snapshotId = snapshotId;
        variant.handlerRef = entry.getLogicalId();
        variant.logicalId = entry.getLogicalId();
        variant.sourceFile = entry.getFilePath();
        variant.startLine = entry.getLine();
        variant.entryKind = entry.getEntryKind() == null ? "UNKNOWN" : entry.getEntryKind().name();
        variant.framework = entry.getFramework();
        variant.language = entry.getLanguage();
        variant.transportBinding.putAll(entry.getTransportBinding());
        variant.transportBinding.put("httpMethod", entry.getHttpMethod());
        variant.transportBinding.put("route", entry.getRoute());
        variant.mountChain.addAll(entry.getMountChain());
        variant.controlBindings.addAll(entry.getControlBindings());
        variant.provenance.addAll(entry.getProvenance());
        variant.resolution = entry.getFilePath() != null && entry.getLine() > 0
                ? "RESOLVED_LOCATION" : "UNRESOLVED_LOCATION";
        variant.legacyEntry = entry;
        Map<String, Object> identity = new TreeMap<String, Object>();
        identity.put("snapshotId", snapshotId);
        identity.put("entryKind", variant.entryKind);
        identity.put("binding", variant.transportBinding);
        identity.put("handler", variant.handlerRef);
        identity.put("sourceFile", variant.sourceFile);
        identity.put("mountChain", variant.mountChain);
        identity.put("controlBindings", variant.controlBindings);
        variant.entryKey = AuditRunContext.digest(identity);
        return variant;
    }
}
