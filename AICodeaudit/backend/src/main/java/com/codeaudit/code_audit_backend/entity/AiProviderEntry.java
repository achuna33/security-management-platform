package com.codeaudit.code_audit_backend.entity;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import javax.persistence.Index;
import java.util.Date;

/**
 * 模型注册表条目（开发设计方案-AI模型配置收敛 §3.2）：
 * 一条 = 一个供应商凭据+端点（账号级）；模型名不放条目上，由用途绑定（{@link AiPurposeBinding}）选择。
 * API Key 仅存 AES-GCM 密文（SecurityAgentSecretCipher），明文只在解析瞬间内存存在。
 */
@Data
@Entity
@Table(name = "ai_provider_entries", indexes = {
        @Index(name = "uk_ai_provider_entry_name", columnList = "entry_name", unique = true)
})
public class AiProviderEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 显示名（如 "DeepSeek 生产"），全局唯一 */
    @Column(name = "entry_name", nullable = false, length = 100)
    private String entryName;

    /** LlmProtocol 名称：OPENAI_COMPATIBLE / DASHSCOPE / ANTHROPIC */
    @Column(nullable = false, length = 32)
    private String protocol;

    /** 原始 provider 标识（如 langgenius/openai_api_compatible/...，匹配与展示用，可空） */
    @Column(name = "provider_alias", length = 128)
    private String providerAlias = "";

    @Column(nullable = false, length = 512)
    private String endpoint = "";

    /** AES-GCM 密文；空 = 未配置 Key */
    @Column(name = "api_key_encrypted", length = 2048)
    private String apiKeyEncrypted;

    @Column(nullable = false)
    private Boolean enabled = Boolean.TRUE;

    /** 最近测试连接结果：SUCCESS / FAILED */
    @Column(name = "last_test_status", length = 16)
    private String lastTestStatus = "";

    @Column(name = "last_test_message", length = 1000)
    private String lastTestMessage = "";

    @Column(name = "last_test_at")
    private Date lastTestAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Date createdAt;

    @Column(name = "updated_at", nullable = false)
    private Date updatedAt;

    @PrePersist
    void prePersist() {
        if (createdAt == null) {
            createdAt = new Date();
        }
        updatedAt = new Date();
    }

    @PreUpdate
    void preUpdate() {
        updatedAt = new Date();
    }
}
