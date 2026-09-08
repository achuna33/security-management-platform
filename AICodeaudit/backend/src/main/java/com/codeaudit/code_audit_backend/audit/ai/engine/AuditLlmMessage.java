package com.codeaudit.code_audit_backend.audit.ai.engine;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/** 通用 LLM 对话消息（system/user/assistant/tool）。 */
@Data
public class AuditLlmMessage {

    public static final String ROLE_SYSTEM = "system";
    public static final String ROLE_USER = "user";
    public static final String ROLE_ASSISTANT = "assistant";
    public static final String ROLE_TOOL = "tool";

    private String role;
    private String content;
    private String toolCallId;
    private String name;
    private List<AuditLlmToolCall> toolCalls;

    public AuditLlmMessage() {
    }

    public AuditLlmMessage(String role, String content) {
        this.role = role;
        this.content = content;
    }

    public static AuditLlmMessage user(String content) {
        return new AuditLlmMessage(ROLE_USER, content);
    }

    public static AuditLlmMessage assistant(String content) {
        return new AuditLlmMessage(ROLE_ASSISTANT, content);
    }

    public static AuditLlmMessage system(String content) {
        return new AuditLlmMessage(ROLE_SYSTEM, content);
    }

    public static AuditLlmMessage assistantTools(String content, List<AuditLlmToolCall> toolCalls) {
        AuditLlmMessage message = new AuditLlmMessage(ROLE_ASSISTANT, content);
        message.setToolCalls(toolCalls == null ? new ArrayList<AuditLlmToolCall>() : toolCalls);
        return message;
    }

    public static AuditLlmMessage tool(String toolCallId, String content) {
        AuditLlmMessage message = new AuditLlmMessage(ROLE_TOOL, content);
        message.setToolCallId(toolCallId);
        return message;
    }

    public boolean hasToolCalls() {
        return toolCalls != null && !toolCalls.isEmpty();
    }
}
