package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class VulnOpsFindingBatchSyncRequest {
    private Long sastSystemId;
    private Long sastProjectId;
    private String systemName;
    private String systemVersion;
    private String systemOwner;
    private Long auditTaskId;
    private List<VulnOpsFindingSyncItem> findings = new ArrayList<>();
}
