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
    /**
     * S3 last-resort 补码结果标记（AVUL-SAST-00015174 契约整改）：
     * null=未触发；UNRESOLVED=模型点名方法但链路未取到码；EXHAUSTED=已取码并复审仍中间态。
     * 仅供 review_reason 细分与观测，不影响结论解析。
     */
    private String supplementOutcome;
    /**
     * chat Agent 工具循环（chat-agent-loop）：中间轮 assistant 正文（除最终答案外），
     * 供落库 thinking 拼接——历史回放时中间轮文本以思考态呈现。null=非循环路径。
     */
    private java.util.List<String> intermediateTexts;
    /** chat Agent 循环实际执行轮次（含收束轮；0=非循环路径）。 */
    private int agentTurns;
    /**
     * W1/TODO-166：轮预算耗尽标记——循环跑满 maxTurns 仍未自然收束（无 emit_answer、
     * 无无工具轮）。A2/TODO-160 的 BUDGET_TURNS 口径 seam：为 true 时覆盖声明不得记 COMPLETE。
     */
    private boolean turnBudgetExhausted;
    /** W2/TODO-167：本 run 上下文压缩次数（治理关闭时为 0；观测/成本口径）。 */
    private int contextCompactions;
    /**
     * W3/TODO-168：本 run 已用掉的失败恢复次数（就地恢复或跨 run 续跑合计）。整 run 至多恢复一次——
     * 调用方据此判定还能否续跑。
     */
    private int recoveryAttempts;
    /** W3/TODO-168：本 outcome 是否为跨 run 续跑后的结果（同 runId 续写；观测口径，不影响结论解析）。 */
    private boolean resumed;
    private com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport evidenceDelivery;

    public com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport getEvidenceDelivery() {
        return evidenceDelivery;
    }

    public void setEvidenceDelivery(com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport evidenceDelivery) {
        this.evidenceDelivery = evidenceDelivery;
    }

    /** 模型点名方法但链路未取到码（补码链路失败信号）。 */
    public static final String SUPPLEMENT_OUTCOME_UNRESOLVED = "UNRESOLVED";
    /** last-resort 已取码并复审、模型仍处中间态（预算/模型侧信号）。 */
    public static final String SUPPLEMENT_OUTCOME_EXHAUSTED = "EXHAUSTED";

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
        outcome.evidenceDelivery = source.getEvidenceDelivery();
        outcome.llmCalls = 1;
        // 单发路径同样透传用量：不透传时依赖 NativeAgentOutcome 记账的调用方 token 恒为 0
        outcome.tokensIn = source.getPromptTokens() == null ? 0L : source.getPromptTokens();
        outcome.tokensOut = source.getCompletionTokens() == null ? 0L : source.getCompletionTokens();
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

    public String getSupplementOutcome() {
        return supplementOutcome;
    }

    public void setSupplementOutcome(String supplementOutcome) {
        this.supplementOutcome = supplementOutcome;
    }

    public java.util.List<String> getIntermediateTexts() {
        return intermediateTexts;
    }

    public void setIntermediateTexts(java.util.List<String> intermediateTexts) {
        this.intermediateTexts = intermediateTexts;
    }

    public int getAgentTurns() {
        return agentTurns;
    }

    public void setAgentTurns(int agentTurns) {
        this.agentTurns = agentTurns;
    }

    public boolean isTurnBudgetExhausted() {
        return turnBudgetExhausted;
    }

    public void setTurnBudgetExhausted(boolean turnBudgetExhausted) {
        this.turnBudgetExhausted = turnBudgetExhausted;
    }

    public int getContextCompactions() {
        return contextCompactions;
    }

    public void setContextCompactions(int contextCompactions) {
        this.contextCompactions = contextCompactions;
    }

    public int getRecoveryAttempts() {
        return recoveryAttempts;
    }

    public void setRecoveryAttempts(int recoveryAttempts) {
        this.recoveryAttempts = recoveryAttempts;
    }

    public boolean isResumed() {
        return resumed;
    }

    public void setResumed(boolean resumed) {
        this.resumed = resumed;
    }
}
