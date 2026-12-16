package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 批次 token 预算按规模放宽：默认关（预算恒为固定值）；开启后只放宽、不收紧，且不越过上限。
 */
class BatchBudgetBreakerLimitTest {

    @Test
    void perTargetBudgetOffKeepsFixedLimit() {
        assertEquals(5_000_000L, BatchBudgetBreaker.resolveLimit(5_000_000L, 0, 530, 30_000_000L));
        assertEquals(5_000_000L, BatchBudgetBreaker.resolveLimit(5_000_000L, 80_000L, 0, 30_000_000L));
        // 0 = 熔断禁用，不因为按规模放宽而被打开
        assertEquals(0L, BatchBudgetBreaker.resolveLimit(0, 80_000L, 530, 30_000_000L));
    }

    @Test
    void perTargetBudgetScalesUpToCeiling() {
        // 小批次：按目标数算出来不到固定值，仍用固定值
        assertEquals(5_000_000L, BatchBudgetBreaker.resolveLimit(5_000_000L, 80_000L, 20, 30_000_000L));
        // 大批次：530 个目标 × 8 万
        assertEquals(42_400_000L, BatchBudgetBreaker.resolveLimit(5_000_000L, 80_000L, 530, 50_000_000L));
        // 目标数极多：压到上限
        assertEquals(30_000_000L, BatchBudgetBreaker.resolveLimit(5_000_000L, 80_000L, 530, 30_000_000L));
    }

    @Test
    void ceilingBelowFixedLimitNeverShrinksTheBudget() {
        assertEquals(5_000_000L, BatchBudgetBreaker.resolveLimit(5_000_000L, 80_000L, 530, 1_000_000L));
    }

    @Test
    void overflowIsSaturatedNotWrapped() {
        assertEquals(30_000_000L, BatchBudgetBreaker.resolveLimit(
                5_000_000L, Long.MAX_VALUE / 2, Integer.MAX_VALUE, 30_000_000L));
    }
}
