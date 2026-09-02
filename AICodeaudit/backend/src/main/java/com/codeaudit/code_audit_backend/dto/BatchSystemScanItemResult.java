package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class BatchSystemScanItemResult {

    private Long systemId;
    private String systemName;
    private String repositoryUrl;
    private Long projectId;
    private Long taskId;
    private String status;
    private boolean success;
    private boolean skipped;
    private boolean replayed;
    private String message;
}
