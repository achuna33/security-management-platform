package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Data;

@Data
public class VulnOpsInboundSystemUpsertRequest {
    private Long vulnOpsSystemId;
    private Long sastSystemId;
    private String systemName;
    private String systemShortName;
    private String systemAbbreviation;
    private String businessLineName;
    private String businessLine;
    private String systemOwner;
    private String repositoryUrl;
    private String testInfo;
    private Boolean internetFacing;
    /** incremental / overwrite，仅用于审计和兼容，实际由调用方决定推送范围。 */
    private String mode;
}
