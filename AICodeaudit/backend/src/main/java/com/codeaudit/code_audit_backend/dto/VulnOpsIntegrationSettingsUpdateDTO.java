package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.List;

@Data
public class VulnOpsIntegrationSettingsUpdateDTO {

    private String apiBaseUrl;
    private Boolean enabled;
    private Boolean autoSyncOnChange;
    private Boolean autoSyncFindingsOnScan;
    private List<String> syncFindingStatuses;
}
