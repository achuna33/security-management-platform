package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/** 配置草稿试连载荷：不落库、不改写已存条目的最近测试状态。
 *  entryId：编辑已有条目时传入，apiKey 留空则回退该条目已存密钥。 */
@Data
public class AiProviderTestDraftDTO {

    private Long entryId;
    /** OPENAI_COMPATIBLE / DASHSCOPE / ANTHROPIC */
    private String protocol;
    private String endpoint;
    /** 草稿密钥；为空且 entryId 存在时回退已存密钥 */
    private String apiKey;
    /** 测试用模型名 */
    private String model;
}
