package com.codeaudit.code_audit_backend.audit.ai;

import java.util.concurrent.atomic.AtomicLong;

/**
 * 批次级 token 预算熔断（2026-10 · 审计第一类"无批次级费用预算/熔断"整改）：
 * 批量审计的并发 target 分发共享同一预算；累计用量达到上限后熔断，
 * 未派发的 target 直接转人工复核（NEEDS_REVIEW），不再消耗模型调用——
 * 防止异常制品（超大批次/补码轮失控）把单次审计费用烧穿。
 *
 * 并发安全：dispatch 为 CompletableFuture 并发，记账与判定均原子。
 * 上限 0 = 禁用（保留旧行为 kill switch）。
 */
public final class BatchBudgetBreaker {

    public static final String TRIP_CODE = "AI_BUDGET_EXCEEDED";
    public static final String TRIP_MESSAGE =
            "批次 token 预算耗尽，本轮未审计的缺陷已转人工复核（费用熔断）";

    private final long maxTotalTokens;
    private final AtomicLong used = new AtomicLong();
    private volatile boolean tripped;

    public BatchBudgetBreaker(long maxTotalTokens) {
        this.maxTotalTokens = maxTotalTokens;
    }

    public boolean isEnabled() {
        return maxTotalTokens > 0;
    }

    public boolean isTripped() {
        return tripped;
    }

    /** 记录一个 target 的实际用量；累计达到上限即熔断（当前 target 的结果保留）。 */
    public void recordUsage(long tokensIn, long tokensOut) {
        if (!isEnabled()) {
            return;
        }
        long total = used.addAndGet(Math.max(0, tokensIn) + Math.max(0, tokensOut));
        if (total >= maxTotalTokens && !tripped) {
            tripped = true;
        }
    }

    public long usedTokens() {
        return used.get();
    }

    public long maxTokens() {
        return maxTotalTokens;
    }
}
