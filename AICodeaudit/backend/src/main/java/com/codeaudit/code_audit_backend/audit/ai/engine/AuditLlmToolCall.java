package com.codeaudit.code_audit_backend.audit.ai.engine;

import lombok.Data;

/** OpenAI 兼容 tool_calls 中的一条 function 调用。 */
@Data
public class AuditLlmToolCall {

    private String id;
    private String name;
    private String arguments = "";

    public AuditLlmToolCall() {
    }

    public AuditLlmToolCall(String id, String name, String arguments) {
        this.id = id;
        this.name = name;
        this.arguments = arguments == null ? "" : arguments;
    }
}
