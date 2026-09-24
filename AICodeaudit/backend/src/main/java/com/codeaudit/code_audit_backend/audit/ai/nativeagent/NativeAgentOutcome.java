package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;

/**
 * 自建 Agent 一次调用的结果，字段语义对齐原 Dify 流式 outcome。
 */
public final class NativeAgentOutcome {

    private String fullAnswer;
    private String fullThinking;
    private String error;
    private String errorCode;
    private String model;
    private AiAuditAnswerParser.ParsedAiAnswer parsed;
    private int llmCalls;
    private long tokensIn;
    private long tokensOut;

    public static NativeAgentOutcome from(SkillEngineInvoker.EngineStreamOutcome source) {
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        if (source == null) {
            outcome.error = "技能引擎未返回结果";
            return outcome;
        }
        outcome.fullAnswer = source.getFullAnswer();
        outcome.fullThinking = source.getFullThinking();
        outcome.error = source.getError();
        outcome.errorCode = source.getErrorCode();
        outcome.model = source.getModel();
        outcome.llmCalls = 1;
        return outcome;
    }

    public static NativeAgentOutcome failed(String error, String errorCode) {
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.error = error;
        outcome.errorCode = errorCode;
        return outcome;
    }

    public boolean hasAnswer() {
        return fullAnswer != null && !fullAnswer.trim().isEmpty();
    }

    public String getFullAnswer() {
        return fullAnswer;
    }

    public String getFullThinking() {
        return fullThinking;
    }

    public String getError() {
        return error;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public String getModel() {
        return model;
    }

    public AiAuditAnswerParser.ParsedAiAnswer getParsed() {
        return parsed;
    }

    public void setFullAnswer(String fullAnswer) {
        this.fullAnswer = fullAnswer;
    }

    public void setFullThinking(String fullThinking) {
        this.fullThinking = fullThinking;
    }

    public void setError(String error) {
        this.error = error;
    }

    public void setErrorCode(String errorCode) {
        this.errorCode = errorCode;
    }

    public void setModel(String model) {
        this.model = model;
    }

    public void setLlmCalls(int llmCalls) {
        this.llmCalls = llmCalls;
    }

    public void setParsed(AiAuditAnswerParser.ParsedAiAnswer parsed) {
        this.parsed = parsed;
    }

    public long getTokensIn() {
        return tokensIn;
    }

    public void setTokensIn(long tokensIn) {
        this.tokensIn = tokensIn;
    }

    public long getTokensOut() {
        return tokensOut;
    }

    public void setTokensOut(long tokensOut) {
        this.tokensOut = tokensOut;
    }

    public int getLlmCalls() {
        return llmCalls;
    }
}
