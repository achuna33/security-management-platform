package com.codeaudit.code_audit_backend.model;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "projects", uniqueConstraints = {
    @UniqueConstraint(columnNames = {"system_id", "version"}, name = "uk_system_version")
})
public class Project {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id; // 项目ID

    @Column(nullable = false)
    private String name; // 项目名称

    @Column(name = "system_id", nullable = false)
    private Long systemId; // 系统ID

    @Column(nullable = false)
    private String version; // 项目版本

    @Column(columnDefinition = "TEXT")
    private String description; // 项目描述

    @Column(nullable = false)
    private String language; // 项目语言

    @Column(name = "detection_method", nullable = false)
    private String detectionMethod; // 检测方法

    @Column(name = "rag_dataset_id", length = 255)
    private String ragDatasetId; // RAG知识库ID（按项目隔离）

    @Column(name = "dify_api_key", length = 512)
    private String difyApiKey; // 项目级 Dify 应用 API Key（按项目隔离）

    @Column(name = "dify_dsl_app_id", length = 255)
    private String difyDslAppId; // 项目级 Dify 应用ID（按项目隔离）

    @Column(name = "dify_doc_id", length = 255)
    private String difyDocId; // 项目级 Dify 文档ID（按项目隔离）

    @Column(name = "dify_kb_section_meta", columnDefinition = "MEDIUMTEXT")
    private String difyKbSectionMeta; // 项目级知识库章节状态JSON（按项目隔离）

    @Column(name = "kb_md_ready", nullable = false, columnDefinition = "boolean default false")
    private Boolean kbMdReady = false; // 项目级知识库MD就绪标记（按项目隔离）

    @Column(name = "config_completed", nullable = false, columnDefinition = "boolean default false")
    private Boolean configCompleted = false; // 配置是否完成

    @Column(name = "audit_completed", nullable = false, columnDefinition = "boolean default false")
    private Boolean auditCompleted = false; // 审计是否完成

    @Column(name = "has_unfixed_vulnerabilities", nullable = false, columnDefinition = "boolean default false")
    private Boolean hasUnfixedVulnerabilities = false; // 是否有未修复的漏洞

    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private ProjectStatus status = ProjectStatus.active; // 项目状态

    @Column(name = "create_time", nullable = false, updatable = false)
    private LocalDateTime createTime = LocalDateTime.now(); // 创建时间

    @Column(name = "update_time", nullable = false)
    private LocalDateTime updateTime = LocalDateTime.now(); // 更新时间

    public enum ProjectStatus {
        active, inactive
    }

    @PreUpdate
    protected void onUpdate() {
        updateTime = LocalDateTime.now();
    }
}