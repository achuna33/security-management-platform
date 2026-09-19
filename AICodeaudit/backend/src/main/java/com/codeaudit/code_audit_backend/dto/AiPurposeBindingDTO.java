package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.Date;

/** 用途绑定展示 DTO：purpose → 条目 + 模型名 + 条目健康状态。 */
@Data
public class AiPurposeBindingDTO {

    /** AUDIT_LLM / RAG_LLM / RAG_EMBEDDING / SECURITY_AGENT / SKILL_ENGINE */
    private String purpose;
    private String purposeLabel;
    private Long entryId;
    private String entryName;
    private String entryProtocol;
    private String entryProtocolLabel;
    private boolean entryEnabled;
    /** 该用途实际使用的模型名 */
    private String modelName;
    private boolean enabled;
    /** 条目协议是否被该用途支持（SECURITY_AGENT 仅 DASHSCOPE，ADR-4） */
    private boolean protocolSupported;
    private Date updatedAt;
    private String updatedBy;
}
