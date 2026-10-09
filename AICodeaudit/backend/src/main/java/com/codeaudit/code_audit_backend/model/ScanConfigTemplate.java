package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "scan_config_templates")
public class ScanConfigTemplate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 100)
    private String name;

    @Column(length = 255)
    private String description;

    @Column(nullable = false, length = 50)
    private String language;

    @Column(nullable = false, length = 50)
    private String engine;

    @Column(name = "security_level")
    private Integer securityLevel;

    @Column(name = "send_email", length = 10)
    private String sendEmail;

    @Column(name = "git_branch", length = 255)
    private String gitBranch;

    @Column(name = "credential_id")
    private Long credentialId;

    @Column(name = "default_scan_mode", length = 32)
    private String defaultScanMode;

    /** 旧兼容字段；依赖代码是否参与分析由 scanComponentVulnerabilities 统一控制。 */
    @Column(name = "scan_dependencies", nullable = false)
    private Boolean scanDependencies = Boolean.FALSE;

    /**
     * 组件漏洞扫描（SCA）开关。M3/TODO-099 起默认开启：SCA 能力早已在管线中
     * （ComponentScanEngine + OSV/NVD hybrid），但默认关闭导致 buildadmin 类项目
     * 零依赖发现（nelexa/zip zip-slip 等 RCE 级依赖漏洞全部漏报）。存量项目配置不受影响。
     */
    @Column(name = "scan_component_vulnerabilities", nullable = false)
    private Boolean scanComponentVulnerabilities = Boolean.TRUE;

    /** AI 审计污点可信度准入阈值（nullable，应用到项目时兜底 0.5）；取代原 include_unhit 布尔开关。 */
    @Column(name = "ai_audit_confidence_threshold")
    private Double aiAuditConfidenceThreshold;

    @Column(name = "security_agent_enabled", nullable = false)
    private Boolean securityAgentEnabled = Boolean.FALSE;

    @Column(name = "security_agent_auto_run", nullable = false)
    private Boolean securityAgentAutoRun = Boolean.TRUE;

    @Column(name = "security_agent_modules", length = 255)
    private String securityAgentModules;

    @Column(name = "security_agent_run_mode", length = 50)
    private String securityAgentRunMode;

    @Column(name = "security_agent_confidence_threshold")
    private Double securityAgentConfidenceThreshold;

    @Column(name = "security_agent_sync_to_vuln_ops", nullable = false)
    private Boolean securityAgentSyncToVulnOps = Boolean.TRUE;

    @Column(name = "unzip_file_blacklist", columnDefinition = "TEXT")
    private String unzipFileBlacklist;

    @Column(name = "force_git_refresh", nullable = false)
    private Boolean forceGitRefresh = Boolean.TRUE;

    @Column(name = "sdk_source_search_enabled", nullable = false)
    private Boolean sdkSourceSearchEnabled = Boolean.TRUE;

    @Column(name = "create_time", nullable = false, updatable = false)
    private LocalDateTime createTime;

    @Column(name = "update_time", nullable = false)
    private LocalDateTime updateTime;

    @PrePersist
    protected void onCreate() {
        LocalDateTime now = LocalDateTime.now();
        createTime = now;
        updateTime = now;
    }

    @PreUpdate
    protected void onUpdate() {
        updateTime = LocalDateTime.now();
    }
}
