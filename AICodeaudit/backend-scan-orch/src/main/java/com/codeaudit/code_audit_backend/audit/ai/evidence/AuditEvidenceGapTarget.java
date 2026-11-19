package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.ArrayList;
import java.util.List;

@Data
public class AuditEvidenceGapTarget {
    public static final String VERSION = "frozen-source-gap-target/1";
    private String version = VERSION;
    private String targetId;
    private String runFingerprint;
    private String scope;
    private String sourceRef;
    private String reasonCode;
    private String requestedAction = "read_source_file";
    private SourceEvidenceRequirement sourceRequirement;
    private String disposition = "OPEN";
    private String blockedBy;
    private int attempts;
    private List<String> receiptIds = new ArrayList<String>();
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private String deliveryDigest;
}
