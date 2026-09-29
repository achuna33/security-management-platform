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

    /** AI 审计污点可信度准入阈值（默认 0.5 = Web 入口基准可信度） */
    private Double aiAuditConfidenceThreshold;

    /** AI 审计总开关：LLM 增强判定层；关闭时 SAST 结论直接入台账（null 视为开启） */
    private Boolean aiAuditEnabled;

    /** 项目级 AI 审计模型覆盖；null/空 = 跟随系统 AUDIT_LLM 绑定 */
    private String aiAuditModel;

    /** 项目级 RAG 生成模型覆盖；null/空 = 跟随系统 RAG_LLM 绑定 */
    private String aiRagModel;

    /** 项目级嵌入模型覆盖；null/空 = 跟随系统 RAG_EMBEDDING 绑定 */
    private String aiEmbeddingModel;

    private Boolean securityAgentEnabled;

    private Boolean securityAgentAutoRun;

    private String securityAgentModules;

    private String securityAgentRunMode;

    private Double securityAgentConfidenceThreshold;

    private Boolean securityAgentSyncToVulnOps;

    private String unzipFileBlacklist;
}
