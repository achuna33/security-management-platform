package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Builder
public class SystemMappingDto {
    private Long id;
    private Long sastSystemId;
    private Long vulnOpsSystemId;
    private String sastSystemName;
    private String sastBusinessLine;
    private String sastSystemOwner;
    private Integer matchScore;
    private String matchBasis;
    private String status;
    private Boolean syncEnabled;
    private LocalDateTime lastSyncAt;
    private String lastSyncError;
    private List<String> versions;
}
