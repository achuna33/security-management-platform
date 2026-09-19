package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/** 条目创建/更新载荷。apiKey：null 或空 = 不变；非空 = 加密覆盖；clearApiKey=true = 清除。 */
@Data
public class AiProviderEntryUpsertDTO {

    private String entryName;
    /** OPENAI_COMPATIBLE / DASHSCOPE / ANTHROPIC */
    private String protocol;
    private String providerAlias;
    private String endpoint;
    private String apiKey;
    private Boolean clearApiKey;
    private Boolean enabled;
}
