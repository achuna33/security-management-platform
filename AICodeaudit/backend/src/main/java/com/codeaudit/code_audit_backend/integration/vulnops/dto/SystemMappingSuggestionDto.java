package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class SystemMappingSuggestionDto {
    private Long sastSystemId;
    private String sastSystemName;
    private String sastBusinessLine;
    private String sastSystemOwner;
    private Long suggestedVulnOpsSystemId;
    private String suggestedSystemName;
    private int matchScore;
    private String matchBasis;
    private boolean alreadyMapped;
}
