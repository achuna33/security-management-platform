package com.codeaudit.code_audit_backend.service.aiprovider;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;

import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * AI 用途枚举（§3.2）：注册表条目被谁消费。绑定层按用途校验条目协议（ADR-4）。
 */
public enum AiPurpose {

    /** 代码审计主模型（NativeAgent 直连 + SKILL 引擎与 Security Agent 复核共享同一绑定） */
    AUDIT_LLM("代码审计模型"),
    /**
     * 交互对话模型（chat/stream-chat 专用，chat-batch-quota-priority §7 方案 C）：
     * 有第二把 Key/更高配额时把交互流量指到独立通道，与批量审计彻底隔离；
     * 未绑定时透明回落 RAG_LLM → AUDIT_LLM（行为零变化），绑定层协议约束与审计一致。
     */
    CHAT_LLM("交互对话模型"),
    /** RAG 生成模型 */
    RAG_LLM("RAG 生成模型"),
    /** RAG 嵌入模型（OpenAI 兼容 /embeddings；不支持时消费方回退哈希向量） */
    RAG_EMBEDDING("RAG 嵌入模型");

    private final String label;
    private final Set<LlmProtocol> supportedProtocols;

    AiPurpose(String label) {
        this(label, EnumSet.allOf(LlmProtocol.class));
    }

    AiPurpose(String label, Set<LlmProtocol> supportedProtocols) {
        this.label = label;
        this.supportedProtocols = Collections.unmodifiableSet(supportedProtocols);
    }

    public String getLabel() {
        return label;
    }

    /** 该用途允许绑定的条目协议；绑定/解析两层都校验（ADR-4：约束在绑定层，改一处） */
    public Set<LlmProtocol> getSupportedProtocols() {
        return supportedProtocols;
    }

    public boolean supports(LlmProtocol protocol) {
        return protocol != null && supportedProtocols.contains(protocol);
    }

    public static AiPurpose parse(String value, AiPurpose fallback) {
        if (value == null || value.trim().isEmpty()) {
            return fallback;
        }
        String normalized = value.trim();
        for (AiPurpose purpose : values()) {
            if (purpose.name().equalsIgnoreCase(normalized)) {
                return purpose;
            }
        }
        return fallback;
    }

    public static Set<AiPurpose> all() {
        return EnumSet.copyOf(Arrays.asList(values()));
    }
}
