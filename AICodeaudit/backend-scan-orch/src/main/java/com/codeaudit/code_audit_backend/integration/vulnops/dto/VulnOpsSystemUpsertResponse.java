package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Data;

@Data
public class VulnOpsSystemUpsertResponse {
    private Long vulnOpsSystemId;
    private Long sastSystemId;
    private String systemName;
    private String businessLine;
    private boolean created;
    private boolean updated;
    private String matchedBy;
}
