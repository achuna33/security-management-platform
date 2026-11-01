package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;

import java.util.List;

/**
 * W2/TODO-167：上下文治理门面——账本判定 + 载体保护压缩 + 权威回填。
 * 循环内核（AgentGraphRunner / PiAgentLoop）每轮发送前 {@link #beforeSend}、
 * 收到响应后 {@link #afterReceive}；null 引用即治理关闭（默认，零行为漂移）。
 */
public final class ContextGovernor {

    /** 压缩后仍超窗的错误码（W3 失败分类矩阵消费：转人工复核，不重试不兜底）。 */
    public static final String CONTEXT_OVERFLOW_CODE = "CONTEXT_OVERFLOW";

    private final ContextBudgetLedger ledger;
    private final ContextCompactor compactor;
    private volatile boolean overflowAfterCompaction;

    public ContextGovernor(long windowTokens, long reserveTokens) {
        this.ledger = new ContextBudgetLedger(windowTokens, reserveTokens);
        this.compactor = new ContextCompactor(ContextCompactor.DEFAULT_KEEP_RECENT);
    }

    public ContextGovernor(ContextBudgetLedger ledger, ContextCompactor compactor) {
        this.ledger = ledger;
        this.compactor = compactor;
    }

    /** 发送前治理：超窗则原地压缩；随后刷新「压缩后仍超窗」判定，并锚定实际发送估算。 */
    public boolean beforeSend(List<AuditLlmMessage> messages) {
        boolean compacted = compactor.compactIfNeeded(messages, ledger);
        overflowAfterCompaction = ledger.needsCompaction(messages);
        ledger.noteSendEstimate(messages);
        return compacted;
    }

    /** 收到响应后：权威 promptTokens 回填 + 校准。 */
    public void afterReceive(Long promptTokens) {
        if (promptTokens == null) {
            return;
        }
        ledger.recordPromptTokens(promptTokens);
    }

    /** 请求侧输出预留计入（如 skillMaxTokens）：阈值给模型输出留足空间。 */
    public void reserveCompletionTokens(long completionTokens) {
        ledger.reserveCompletionTokens(completionTokens);
    }

    /** 压缩后估算仍超窗（载体+近窗本身就大于窗口预算）——调用方应显式终止。 */
    public boolean isOverflowAfterCompaction() {
        return overflowAfterCompaction;
    }

    public ContextBudgetLedger getLedger() {
        return ledger;
    }

    public int getCompactionCount() {
        return ledger.getCompactionCount();
    }
}
