package com.codeaudit.code_audit_backend.audit.ai.engine;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/** 技能引擎一次流式调用的聚合结果。 */
@Data
public class AuditLlmResult {

    private String fullAnswer = "";
    private String fullThinking = "";
    /** stop/length/tool_calls 等；超时为 TIMEOUT */
    private String finishReason;
    private boolean timedOut;
    private String error;
    private String errorCode;
    /** 实际使用的模型（快照/日志） */
    private String model;
    /** provider 返回的用量（未返回则为 null，调用方按 unknown 处理） */
    private Long promptTokens;
    private Long completionTokens;
    private List<AuditLlmToolCall> toolCalls = new ArrayList<AuditLlmToolCall>();
    private com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport evidenceDelivery;

    public boolean hasAnswer() {
        return fullAnswer != null && !fullAnswer.trim().isEmpty();
    }

    public boolean hasToolCalls() {
        return toolCalls != null && !toolCalls.isEmpty();
    }
}
