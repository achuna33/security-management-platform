package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 系统设置 - AI 模型 / Dify Provider 配置（脱敏返回）。
 */
@Data
public class AiModelSettingsDTO {

    /** Dify 服务根地址，如 http://localhost 或 http://dify-nginx */
    private String difyBaseUrl;

    /** Dify 应用 API 完整地址（含 /v1/chat-messages），与运行时 DIFY_API_URL 一致 */
    private String difyApiUrl;

    /** Console 登录邮箱 */
    private String consoleEmail;

    /** 是否已配置 Console 密码 */
    private boolean consolePasswordConfigured;

    /** Provider 标识，如 openai_api_compatible / openai / deepseek */
    private String provider;

    /** Provider API Endpoint（模型服务地址） */
    private String modelEndpoint;

    /** 是否已配置模型 API Key */
    private boolean modelApiKeyConfigured;

    /** 自定义模型名称（openai_api_compatible 等需要） */
    private String customModelName;

    /** 模型类型：llm | text-embedding */
    private String modelType;

    /** 对话模式：chat | completion（兼容 Provider 用） */
    private String mode;

    /** 当前已选：RAG 生成模型 */
    private String llmModelRag;

    /** 当前已选：代码审计模型 */
    private String llmModelAudit;

    /** 当前已选：嵌入模型 */
    private String embeddingModel;

    /** 嵌入模型 Provider */
    private String embeddingProvider;

    /** 自建 Agent 直连是否就绪（endpoint + API Key + 审计模型名） */
    private boolean configured;
}
