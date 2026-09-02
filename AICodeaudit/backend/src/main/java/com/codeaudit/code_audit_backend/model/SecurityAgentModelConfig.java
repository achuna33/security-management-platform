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
@Table(name = "security_agent_model_configs")
public class SecurityAgentModelConfig {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 32)
    private String provider = "DASHSCOPE";

    @Column(length = 512)
    private String endpoint = "";

    @Column(name = "api_key_encrypted", length = 2048)
    private String apiKeyEncrypted;

    @Column(name = "model_name", nullable = false, length = 128)
    private String modelName = "qwen-plus";

    @Column(name = "model_enabled", nullable = false)
    private Boolean modelEnabled = false;

    @Column(nullable = false)
    private Double temperature = 0.1D;

    @Column(name = "fail_open", nullable = false)
    private Boolean failOpen = true;

    @Column(name = "max_candidates", nullable = false)
    private Integer maxCandidates = 30;

    @Column(name = "min_confidence", nullable = false)
    private Double minConfidence = 0.75D;

    @Column(name = "include_evidence", nullable = false)
    private Boolean includeEvidence = true;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @PrePersist
    public void prePersist() {
        LocalDateTime now = LocalDateTime.now();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    public void preUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
