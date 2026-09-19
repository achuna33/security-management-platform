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

    /** 代码审计主模型（NativeAgent 直连 + SKILL 引擎共享默认） */
    AUDIT_LLM("代码审计模型"),
    /** RAG 生成模型 */
    RAG_LLM("RAG 生成模型"),
    /** RAG 嵌入模型（OpenAI 兼容 /embeddings；不支持时消费方回退哈希向量） */
    RAG_EMBEDDING("RAG 嵌入模型"),
    /** Security Agent 评审模型（Sidecar 运行时当前仅实现 DASHSCOPE，ADR-4） */
    SECURITY_AGENT("Security Agent 评审模型", EnumSet.of(LlmProtocol.DASHSCOPE)),
    /** 技能检测引擎模型（SHARED 模式的显式绑定；未绑定时回退 AUDIT_LLM） */
    SKILL_ENGINE("技能检测引擎模型");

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
