package com.codeaudit.code_audit_backend.dto;

import lombok.Data;
import java.time.LocalDateTime;

@Data
public class ProjectConfigDTO {
    private Long id;
    private Long projectId;
    private String projectName;
    private Long systemId;
    private String version;
    private String language;
    private String engine;
    private Integer securityLevel;
    private String sendEmail;
    private String detectionMethod;
    private Long gitConfigId;
    private String gitUrl;
    private String gitBranch;
    private Long credentialId;
    private String fileUuid;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;

    /** full | incremental */
    private String defaultScanMode;

    private Boolean firstScanCompleted;

    private Boolean scanDependencies;

    private Boolean scanComponentVulnerabilities;

    private String unzipFileBlacklist;
}
