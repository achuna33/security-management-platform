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

    private Boolean sdkSourceSearchEnabled;

    /** Git 拉取项目保存时是否强制重新拉取并打包源码。 */
    private Boolean forceGitRefresh;

    private Boolean scanComponentVulnerabilities;

    private Boolean includeUnhitFindingsInAiAudit;

    private Boolean securityAgentEnabled;

    private Boolean securityAgentAutoRun;

    private String securityAgentModules;

    private String securityAgentRunMode;

    private Double securityAgentConfidenceThreshold;

    private Boolean securityAgentSyncToVulnOps;

    private String unzipFileBlacklist;
}
