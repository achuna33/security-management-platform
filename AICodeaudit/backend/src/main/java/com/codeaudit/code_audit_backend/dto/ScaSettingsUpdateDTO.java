package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class ScaSettingsUpdateDTO {

    private Boolean scanEnabled;
    private Boolean failSoft;
    private Integer maxPackages;
    private Integer jarUnpackMaxDepth;
    private Boolean includeTestScope;
    private Boolean requireResolvedVersion;
    private Boolean reachabilityEnabled;
    private Boolean syncToAiQueue;
    private Boolean vulnIntelEnabled;
    private Boolean localFirst;
    private Boolean onlineFallback;
    private Boolean syftEnabled;
    private String syftBinary;
    private Integer syftTimeoutSeconds;
}
