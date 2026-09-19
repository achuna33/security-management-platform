package com.codeaudit.code_audit_backend.entity;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import java.util.Date;

/**
 * 用途绑定（§3.2）：一个用途（审计 LLM / RAG 生成 / RAG 嵌入 / Security Agent / 技能引擎）
 * 绑定到一个注册表条目并选择该用途实际使用的模型名。
 * 主键为 purpose 字符串（见 service.aiprovider.AiPurpose），引用完整性由服务层校验（删除被引用条目 → 409）。
 */
@Data
@Entity
@Table(name = "ai_purpose_bindings", indexes = {
        @Index(name = "idx_ai_purpose_binding_entry", columnList = "entry_id")
})
public class AiPurposeBinding {

    /** AiPurpose 名称（AUDIT_LLM / RAG_LLM / RAG_EMBEDDING / SECURITY_AGENT / SKILL_ENGINE） */
    @Id
    @Column(name = "purpose", length = 32)
    private String purpose;

    /** 引用的 ai_provider_entries.id（服务层校验存在性） */
    @Column(name = "entry_id", nullable = false)
    private Long entryId;

    /** 该用途实际使用的模型名（"用的时候选模型"） */
    @Column(name = "model_name", nullable = false, length = 128)
    private String modelName = "";

    @Column(nullable = false)
    private Boolean enabled = Boolean.TRUE;

    @Column(name = "updated_at", nullable = false)
    private Date updatedAt;

    @Column(name = "updated_by", length = 64)
    private String updatedBy = "";

    @PrePersist
    @PreUpdate
    void touch() {
        updatedAt = new Date();
    }
}
