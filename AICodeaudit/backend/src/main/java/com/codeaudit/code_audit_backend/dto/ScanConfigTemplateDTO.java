package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class ScanConfigTemplateDTO {

    private Long id;
    private String name;
    private String description;
    private String language;
    private String engine;
    private Integer securityLevel;
    private String sendEmail;
    private String gitBranch;
    private Long credentialId;
    private String defaultScanMode;
    private Boolean scanDependencies;
    private Boolean scanComponentVulnerabilities;
    private Boolean includeUnhitFindingsInAiAudit;
    private Boolean securityAgentEnabled;
    private Boolean securityAgentAutoRun;
    private String securityAgentModules;
    private String securityAgentRunMode;
    private Double securityAgentConfidenceThreshold;
    private Boolean securityAgentSyncToVulnOps;
    private String unzipFileBlacklist;
    /** Git 扫描时是否每次重新拉取源码。 */
    private Boolean forceGitRefresh;
    private Boolean sdkSourceSearchEnabled;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
