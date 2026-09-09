package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.common.error.ErrorCode;
import lombok.Data;

/**
 * SKILL 模式模型解析结果：来自共享配置源（AI 模型配置页双写的中性键）或独立配置（skill_engine_config）。
 * ok=false 时 message 为面向用户的可读指引、errorCode 为 {@link ErrorCode} wire（§7.6）。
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

    public static SharedModelConfig fail(ErrorCode errorCode, String message) {
        SharedModelConfig config = new SharedModelConfig();
        config.setOk(false);
        config.setErrorCode(errorCode != null ? errorCode.getCode() : ErrorCode.INTERNAL_ERROR.getCode());
        config.setMessage(message != null ? message : "");
        return config;
    }

    /** @deprecated 使用 {@link #fail(ErrorCode, String)} */
    @Deprecated
    public static SharedModelConfig fail(String errorCode, String message) {
        ErrorCode known = ErrorCode.fromCodeOrNull(errorCode);
        if (known != null) {
            return fail(known, message);
        }
        SharedModelConfig config = new SharedModelConfig();
        config.setOk(false);
        config.setErrorCode(errorCode);
        config.setMessage(message != null ? message : "");
        return config;
    }
}
