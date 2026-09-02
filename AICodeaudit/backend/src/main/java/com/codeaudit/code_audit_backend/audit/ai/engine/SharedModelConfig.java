package com.codeaudit.code_audit_backend.audit.ai.engine;

import lombok.Data;

/**
 * SKILL 模式模型解析结果：来自共享配置源（AI 模型配置页双写的中性键）或独立配置（skill_engine_config）。
 * ok=false 时 message 为面向用户的可读指引、errorCode 为稳定错误码（设计文档 §7.6，快速失败不静默降级）。
 */
@Data
public class SharedModelConfig {

    public static final String SOURCE_SHARED = "SHARED";
    public static final String SOURCE_DEDICATED = "DEDICATED";

    /** 模型名来源（§7.3 审计追溯） */
    public static final String MODEL_SOURCE_SNAPSHOT = "SNAPSHOT";
    public static final String MODEL_SOURCE_LLM_AUDIT_MODEL = "LLM_AUDIT_MODEL";
    public static final String MODEL_SOURCE_DIFY_CUSTOM = "DIFY_CUSTOM_MODEL_NAME";
    public static final String MODEL_SOURCE_DEDICATED = "DEDICATED_CONFIG";

    // ---- 稳定错误码（§7.6） ----
    public static final String CODE_SHARED_PROVIDER_UNSUPPORTED = "SHARED_PROVIDER_UNSUPPORTED";
    public static final String CODE_SHARED_ENDPOINT_MISSING = "SHARED_ENDPOINT_MISSING";
    public static final String CODE_SHARED_KEY_MISSING = "SHARED_KEY_MISSING";
    public static final String CODE_SHARED_KEY_DECRYPT_FAILED = "SHARED_KEY_DECRYPT_FAILED";
    public static final String CODE_ENGINE_MODEL_UNRESOLVED = "ENGINE_MODEL_UNRESOLVED";
    public static final String CODE_SNAPSHOT_PROVIDER_MISMATCH = "SNAPSHOT_PROVIDER_MISMATCH";
    public static final String CODE_SHARED_MODEL_PROVIDER_UNRESOLVED = "SHARED_MODEL_PROVIDER_UNRESOLVED";
    public static final String CODE_DEDICATED_CONFIG_INCOMPLETE = "DEDICATED_CONFIG_INCOMPLETE";
    public static final String CODE_AUDIT_CONTEXT_INCOMPLETE = "AUDIT_CONTEXT_INCOMPLETE";

    private boolean ok;
    private String message = "";
    private String errorCode;
    /** SHARED / DEDICATED */
    private String source;
    /** 规范化 Provider 标识（SHARED 绑定身份的一半） */
    private String providerId = "";
    private LlmProtocol protocol;
    /** 共享源的原始 Dify provider 别名（错误提示与展示用） */
    private String providerAlias = "";
    private String endpoint = "";
    /** 已解密，仅内存使用 */
    private String apiKey = "";
    private String model = "";
    /** 模型名解析来源（SNAPSHOT/LLM_AUDIT_MODEL/DIFY_CUSTOM_MODEL_NAME/DEDICATED_CONFIG） */
    private String modelNameSource = "";
    private boolean apiKeyConfigured;
    /** providerId + endpoint 的不可逆绑定指纹（§7.1） */
    private String providerBinding;
    /** §7.1 绑定校验结果：OK|SKIPPED|FAILED */
    private String providerCheck = "SKIPPED";

    public static SharedModelConfig fail(String errorCode, String message) {
        SharedModelConfig config = new SharedModelConfig();
        config.setOk(false);
        config.setErrorCode(errorCode);
        config.setMessage(message != null ? message : "");
        return config;
    }
}
