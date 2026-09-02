package com.codeaudit.code_audit_backend.audit.ai.engine;

import lombok.AllArgsConstructor;
import lombok.Data;

/** 通用 LLM 对话消息（system/user/assistant）。 */
@Data
@AllArgsConstructor
public class AuditLlmMessage {

    public static final String ROLE_SYSTEM = "system";
    public static final String ROLE_USER = "user";
    public static final String ROLE_ASSISTANT = "assistant";

    private String role;
    private String content;

    public static AuditLlmMessage user(String content) {
        return new AuditLlmMessage(ROLE_USER, content);
    }

    public static AuditLlmMessage assistant(String content) {
        return new AuditLlmMessage(ROLE_ASSISTANT, content);
    }

    public static AuditLlmMessage system(String content) {
        return new AuditLlmMessage(ROLE_SYSTEM, content);
    }
}
