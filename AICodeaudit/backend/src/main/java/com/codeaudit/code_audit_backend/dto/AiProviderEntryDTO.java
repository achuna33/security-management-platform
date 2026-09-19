package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.Date;
import java.util.List;

/** 注册表条目展示 DTO：密钥仅回显脱敏摘要（MaskingUtil），无明文查看通道。 */
@Data
public class AiProviderEntryDTO {

    private Long id;
    private String entryName;
    /** OPENAI_COMPATIBLE / DASHSCOPE / ANTHROPIC */
    private String protocol;
    private String protocolLabel;
    private String providerAlias;
    private String endpoint;
    private boolean apiKeyConfigured;
    /** 服务端解密后脱敏（前3后4），仅供人工核对 */
    private String apiKeyMasked;
    private boolean enabled;
    private String lastTestStatus;
    private String lastTestMessage;
    private Date lastTestAt;
    private Date createdAt;
    private Date updatedAt;
    /** 引用该条目的用途（影响面提示，§2.2） */
    private List<String> boundPurposes;
}
