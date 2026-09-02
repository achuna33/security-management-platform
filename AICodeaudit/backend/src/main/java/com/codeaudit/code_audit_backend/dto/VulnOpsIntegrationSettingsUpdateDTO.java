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
    /** 与漏洞运营平台 integration.sast.sync-token 保持一致；空表示不修改已有值 */
    private String syncToken;
}
