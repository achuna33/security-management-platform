package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class VulnOpsInboundSystemUpsertResponse {
    private Long sastSystemId;
    private Long vulnOpsSystemId;
    private String systemName;
    private String businessLine;
    private boolean created;
    private boolean updated;
    private String matchedBy;
}
