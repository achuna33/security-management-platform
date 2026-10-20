package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 系统设置 - AI 模型配置更新请求。
 * 密钥类字段传空字符串表示保持原值不变。Dify Console 相关字段已下线。
 */
@Data
public class AiModelSettingsUpdateDTO {

    private String provider;

    private String modelEndpoint;

    /** 留空则保持原 Key */
    private String modelApiKey;

    private String customModelName;

    /** llm | text-embedding */
    private String modelType;

    /** chat | completion */
    private String mode;

    private String llmModelRag;

    private String llmModelAudit;

    private String embeddingModel;

    private String embeddingProvider;
}
