package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class VulnOpsSystemUpsertRequest {
    private Long sastSystemId;
    private String systemName;
    private String systemAbbreviation;
    private String businessLineName;
    private String systemOwner;
    private String repositoryUrl;
    private Boolean internetFacing;
    private List<String> versions = new ArrayList<>();
}
