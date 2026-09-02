package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class ComponentSystemUsageRowDTO {
    private Long systemId;
    private String systemName;
    private String systemShortName;
    private String businessLine;
    private String systemOwner;
    private Long projectId;
    private String projectName;
    private String projectVersion;
    private Long taskId;
    private String ecosystem;
    private String packageName;
    private String componentVersion;
    private String scope;
    private Boolean direct;
    private Boolean versionResolved;
    private String resolutionConfidence;
    private String resolutionSource;
    private String sourcePath;
    private Integer vulnCount;
    private LocalDateTime detectedTime;
}
