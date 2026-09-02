package com.audit.integration.sast.dto;

import lombok.Data;

@Data
public class SastSystemPushRequest {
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
    private String mode;
}
