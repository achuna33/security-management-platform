package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Data;

@Data
public class VulnOpsSystemListItem {
    private Long id;
    private Long sastSystemId;
    private String systemName;
    private String systemAbbreviation;
    private String businessLine;
    private String systemOwner;
}
