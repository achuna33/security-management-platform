package com.codeaudit.code_audit_backend.audit.ai.engine;

/**
 * 技能引擎直连 LLM 的协议（SKILL 模式下可选用）。
 */
public enum LlmProtocol {

    /** OpenAI 兼容 /chat/completions（GLM/Qwen 兼容模式/DeepSeek/OpenAI/vLLM/Ollama 等） */
    OPENAI_COMPATIBLE("OpenAI 兼容"),
    /** 阿里 DashScope 原生 generation API（X-DashScope-SSE 流式） */
    DASHSCOPE("DashScope 原生"),
    /** Anthropic Messages API（x-api-key + anthropic-version） */
    ANTHROPIC("Anthropic");

    private final String label;

    LlmProtocol(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public static LlmProtocol parse(String value, LlmProtocol fallback) {
        if (value == null || value.trim().isEmpty()) {
            return fallback;
        }
        String normalized = value.trim();
        for (LlmProtocol protocol : values()) {
            if (protocol.name().equalsIgnoreCase(normalized)) {
                return protocol;
            }
        }
        return fallback;
    }
}
