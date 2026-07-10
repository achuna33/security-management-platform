package com.codeaudit.code_audit_backend.model;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "project_configs")
public class ProjectConfig {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id; // 项目配置ID

    @Column(name = "project_id", nullable = false, unique = true)
    private Long projectId; // 项目ID

    @Column(name = "project_name", nullable = false)
    private String projectName; // 项目名称

    @Column(name = "system_id", nullable = false)
    private Long systemId; // 系统ID

    @Column(nullable = false)
    private String version; // 项目版本

    @Column(nullable = false)
    private String language; // 项目语言

    @Column(nullable = false)
    private String engine; // 使用的引擎

    @Column(name = "security_level", nullable = false)
    private Integer securityLevel; // 安全级别

    @Column(name = "send_email", nullable = false)
    private String sendEmail; // 发送邮件

    @Column(name = "detection_method", nullable = false)
    private String detectionMethod; // 检测方法

    @Column(name = "git_config_id")
    private Long gitConfigId; // Git配置ID

    @Column(name = "file_uuid")
    private String fileUuid; // 文件UUID

    /** 上次成功构建 Neo4j 调用图时对应的上传制品指纹：sha256 + 解包层数。 */
    @Column(name = "call_graph_content_sha256", length = 96)
    private String callGraphContentSha256;

    /** 项目默认扫描模式：full | incremental */
    @Column(name = "default_scan_mode", length = 16)
    private String defaultScanMode;

    /** 是否已完成至少一次成功扫描（首次扫描强制全量） */
    @Column(name = "first_scan_completed", nullable = false)
    private Boolean firstScanCompleted = false;

    /** 是否扫描依赖代码；默认关闭，避免第三方依赖影响 SAST 结果。 */
    @Column(name = "scan_dependencies", nullable = false)
    private Boolean scanDependencies = false;

    /** 是否扫描组件漏洞；默认关闭，避免 SCA 影响纯 SAST 扫描流程。 */
    @Column(name = "scan_component_vulnerabilities", nullable = false)
    private Boolean scanComponentVulnerabilities = false;

    /** 项目级解压黑名单，按行/逗号分隔；与全局 Unzip_file_blackList 合并。 */
    @Column(name = "unzip_file_blacklist", columnDefinition = "TEXT")
    private String unzipFileBlacklist;

    @Column(name = "create_time", nullable = false, updatable = false)
    private LocalDateTime createTime = LocalDateTime.now(); // 创建时间

    @Column(name = "update_time", nullable = false)
    private LocalDateTime updateTime = LocalDateTime.now(); // 更新时间

    @PreUpdate
    protected void onUpdate() {
        updateTime = LocalDateTime.now();
    }
}
