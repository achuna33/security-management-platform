package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 系统设置 - AI 模型配置更新请求。
 * 密钥类字段传空字符串表示保持原值不变。
 */
@Data
public class AiModelSettingsUpdateDTO {

    /** 已废弃：Dify 服务地址由安装配置提供，保留字段仅兼容旧客户端。 */
    private String difyBaseUrl;

    /** 已废弃：Dify API 地址由安装配置提供，保留字段仅兼容旧客户端。 */
    private String difyApiUrl;

    private String consoleEmail;

    /** 留空则保持原密码 */
    private String consolePassword;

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

    /**
     * 是否在保存后将 Provider 凭证同步写入 Dify。
     * 默认 true。
     */
    private Boolean syncToDify;
}
