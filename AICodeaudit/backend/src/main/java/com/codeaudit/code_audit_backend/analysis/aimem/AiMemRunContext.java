package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 一次 AI_MEM run 的执行上下文：token 用量累计 + 双预算闸（时间 / token）+ 取消标记。
 * 在 executor 线程内贯穿 PiAgentAuditor / AiMemLlmAuditor 调用栈，
 * 每轮 LLM 调用前 checkAbort()，调用后 recordUsage()。
 * 线程安全：字段均为原子类型。
 */
public class AiMemRunContext {

    private final long deadlineMillis;
    private final long maxTokensTotal;
    private final AtomicLong promptTokens = new AtomicLong();
    private final AtomicLong completionTokens = new AtomicLong();
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private final AtomicBoolean tokensUnknown = new AtomicBoolean(false);

    public AiMemRunContext(long deadlineMillis, long maxTokensTotal) {
        this.deadlineMillis = deadlineMillis;
        this.maxTokensTotal = maxTokensTotal;
    }

    /** 每轮 LLM 调用前调用：取消 / 超时 / token 超限即抛 AiMemRunAbortedException。 */
    public void checkAbort() {
        if (cancelled.get()) {
            throw new AiMemRunAbortedException(ErrorCode.AI_MEM_CANCELLED, "AI 技能引擎 run 已取消");
        }
        if (deadlineMillis > 0 && System.currentTimeMillis() > deadlineMillis) {
            throw new AiMemRunAbortedException(ErrorCode.AI_MEM_RUN_TIMEOUT,
                    "AI 技能引擎 run 超过时间预算");
        }
        if (isTokenBudgetExceeded()) {
            throw new AiMemRunAbortedException(ErrorCode.AI_MEM_TOKEN_BUDGET_EXCEEDED,
                    "AI 技能引擎 run 超过 token 预算: total=" + totalTokens()
                            + " max=" + maxTokensTotal);
        }
    }

    /** 每轮 LLM 调用后调用：累计 provider 返回的 usage（未返回标记 unknown）。 */
    public void recordUsage(Long prompt, Long completion) {
        if (prompt != null && prompt >= 0) {
            promptTokens.addAndGet(prompt);
        } else {
            tokensUnknown.set(true);
        }
        if (completion != null && completion >= 0) {
            completionTokens.addAndGet(completion);
        } else {
            tokensUnknown.set(true);
        }
    }

    public void recordUsage(AuditLlmResult result) {
        if (result != null) {
            recordUsage(result.getPromptTokens(), result.getCompletionTokens());
        }
    }

    public void markCancelled() {
        cancelled.set(true);
    }

    public boolean isCancelled() {
        return cancelled.get();
    }

    public boolean isTokenBudgetExceeded() {
        return maxTokensTotal > 0 && totalTokens() > maxTokensTotal;
    }

    public long totalTokens() {
        return promptTokens.get() + completionTokens.get();
    }

    public long getPromptTokens() {
        return promptTokens.get();
    }

    public long getCompletionTokens() {
        return completionTokens.get();
    }

    /** 任一轮 provider 未返回 usage 即为 true（台账区分"计量缺失"与"确为 0"）。 */
    public boolean isTokensUnknown() {
        return tokensUnknown.get();
    }

    public long getMaxTokensTotal() {
        return maxTokensTotal;
    }

    /** 时间预算界（TODO-160 覆盖声明绑定用；0=未设置）。 */
    public long getDeadlineMillis() {
        return deadlineMillis;
    }
}
