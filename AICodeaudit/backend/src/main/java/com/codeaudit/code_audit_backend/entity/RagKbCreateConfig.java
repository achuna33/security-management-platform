package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "rag_kb_create_config")
@EntityListeners(AuditingEntityListener.class)
public class RagKbCreateConfig {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id", nullable = false)
    private Long projectId;

    @Column(name = "project_name", length = 255)
    private String projectName;

    @Column(name = "text", columnDefinition = "MEDIUMTEXT")
    private String text;

    @Column(name = "indexing_technique", nullable = false, length = 40)
    private String indexingTechnique;

    @Column(name = "embedding_model", length = 255)
    private String embeddingModel;

    @Column(name = "embedding_provider", length = 255)
    private String embeddingProvider;

    @Column(name = "process_rule_json", columnDefinition = "MEDIUMTEXT")
    private String processRuleJson;

    @Column(name = "last_used_at")
    private Date lastUsedAt;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}

