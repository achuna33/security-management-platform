package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-116 批末 429 限流补审轮：错误码识别 / 轮控条件 / 冷却解析 / 轮次行为（假派发器直驱）。
 */
class RateLimitReauditTest {

    // ---- isRateLimitErrorCode：仅 429 语义参与补审 ----

    @Test
    void rateLimitErrorCodesAreRecognized() {
        assertTrue(HitDefectAuditOrchestrator.isRateLimitErrorCode("HTTP_429"),
                "上游透传 wire 码 HTTP_429 应命中");
        assertTrue(HitDefectAuditOrchestrator.isRateLimitErrorCode(ErrorCode.RATE_LIMITED.getCode()),
                "RATE_LIMITED 枚举 wire 应命中");
    }

    @Test
    void nonRateLimitErrorCodesAreExcluded() {
        assertFalse(HitDefectAuditOrchestrator.isRateLimitErrorCode(ErrorCode.LLM_QUOTA_EXHAUSTED.getCode()),
                "GLM 429+1113 余额不足（QUOTA_EXHAUSTED）充值才能解决，不补审");
        assertFalse(HitDefectAuditOrchestrator.isRateLimitErrorCode(ErrorCode.AUDIT_CANCELLED.getCode()));
        assertFalse(HitDefectAuditOrchestrator.isRateLimitErrorCode("HTTP_503"));
        assertFalse(HitDefectAuditOrchestrator.isRateLimitErrorCode(null));
        assertFalse(HitDefectAuditOrchestrator.isRateLimitErrorCode(""));
    }

    // ---- shouldRunReauditRound：开关/取消/队列/轮数四类终止 ----

    @Test
    void reauditRoundGateMatrix() {
        assertTrue(HitDefectAuditOrchestrator.shouldRunReauditRound(3, 1, 2, true, false));
        assertTrue(HitDefectAuditOrchestrator.shouldRunReauditRound(1, 2, 2, true, false),
                "最后一轮允许边界 round==maxRounds");
        assertFalse(HitDefectAuditOrchestrator.shouldRunReauditRound(3, 1, 2, false, false), "开关关闭");
        assertFalse(HitDefectAuditOrchestrator.shouldRunReauditRound(3, 1, 2, true, true), "批次取消");
        assertFalse(HitDefectAuditOrchestrator.shouldRunReauditRound(0, 1, 2, true, false), "队列空");
        assertFalse(HitDefectAuditOrchestrator.shouldRunReauditRound(2, 3, 2, true, false), "轮数耗尽");
        assertFalse(HitDefectAuditOrchestrator.shouldRunReauditRound(2, 1, 0, true, false), "maxRounds=0 等价关闭");
    }

    // ---- resolveReauditCooldownMs ----

    @Test
    void cooldownResolvesAndClamps() {
        assertEquals(60_000L, HitDefectAuditOrchestrator.resolveReauditCooldownMs(60));
        assertEquals(0L, HitDefectAuditOrchestrator.resolveReauditCooldownMs(0));
        assertEquals(0L, HitDefectAuditOrchestrator.resolveReauditCooldownMs(-5));
    }

    // ---- runRateLimitReauditRounds 轮次行为（假派发器直驱，同步执行器 + 1ms 冷却） ----

    @Test
    void reauditRoundRecoversAfterCooldown() {
        HitDefectAuditOrchestrator orch = newOrchestrator();
        AiAuditLogService logService = mock(AiAuditLogService.class);
        ReflectionTestUtils.setField(orch, "aiAuditLogService", logService);
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext();
        ctx.rateLimitRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, 1));
        ctx.failed.set(1);
        AtomicInteger calls = new AtomicInteger();
        AtomicInteger roundSeen = new AtomicInteger(-1);

        int rounds = orch.runRateLimitReauditRounds(ctx, (c, target, index, round) -> {
            calls.incrementAndGet();
            roundSeen.set(round);
            if (round == 1) {
                // 仍限流失败：真实 dispatchOneTarget 失败分支会回灌补审队列
                c.rateLimitRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, index));
                return null;
            }
            // 补审轮成功：真实成功分支的计数回退（failed→processed，守恒 processed+skipped+failed；
            // 救回计数写统一 reattachRecovered，由轮次层分流到 rateLimitRecovered）
            c.failed.decrementAndGet();
            c.reattachRecovered.incrementAndGet();
            c.processed.incrementAndGet();
            return null;
        }, Runnable::run, 1L, true, 2);

        assertEquals(2, rounds, "第 1 轮仍限流、第 2 轮救回，共 2 轮");
        assertEquals(2, ctx.reauditRounds);
        assertEquals(2, calls.get());
        assertEquals(2, roundSeen.get(), "最后派发的是第 2 轮");
        assertEquals(0, ctx.rateLimitRequeue.size(), "救回后无残留");
        assertEquals(1, ctx.rateLimitRecovered.get());
        assertEquals(0, ctx.failed.get());
        assertEquals(1, ctx.processed.get());
        // 每轮开始+结束各一条 RATE_LIMIT_REAUDIT_ROUND 事件
        verify(logService, times(4)).record(any());
    }

    @Test
    void reauditStopsAtMaxRoundsWithRemainingRateLimited() {
        HitDefectAuditOrchestrator orch = newOrchestrator();
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext();
        ctx.rateLimitRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, 1));
        ctx.failed.set(1);
        AtomicInteger calls = new AtomicInteger();

        int rounds = orch.runRateLimitReauditRounds(ctx, (c, target, index, round) -> {
            calls.incrementAndGet();
            c.rateLimitRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, index));
            return null;
        }, Runnable::run, 1L, true, 1);

        assertEquals(1, rounds, "maxRounds=1：一轮后即止");
        assertEquals(1, ctx.rateLimitRequeue.size(), "仍限流的目标留在队列（终态仍限流数）");
        assertEquals(0, ctx.rateLimitRecovered.get());
        assertEquals(1, ctx.failed.get(), "未救回，failed 计数保持");
    }

    @Test
    void reauditDisabledSkipsDispatchEntirely() {
        HitDefectAuditOrchestrator orch = newOrchestrator();
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext();
        ctx.rateLimitRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, 1));
        AtomicInteger calls = new AtomicInteger();

        int rounds = orch.runRateLimitReauditRounds(ctx, (c, target, index, round) -> {
            calls.incrementAndGet();
            return null;
        }, Runnable::run, 1L, false, 2);

        assertEquals(0, rounds);
        assertEquals(0, calls.get(), "开关关闭不派发");
        assertEquals(1, ctx.rateLimitRequeue.size(), "队列原样保留");
    }

    @Test
    void reauditAbortsWhenBatchCancelled() {
        HitDefectAuditOrchestrator orch = newOrchestrator();
        HitDefectAuditProgressReporter cancelledReporter = mock(HitDefectAuditProgressReporter.class);
        when(cancelledReporter.isCancelled()).thenReturn(true);
        HitDefectAuditOrchestrator.BatchDispatchContext ctx =
                new HitDefectAuditOrchestrator.BatchDispatchContext(
                        HitDefectAuditOptions.defaults(61L), cancelledReporter, new Semaphore(4),
                        "tester", 61L, 1L, "sess-1", "defect_audit", "project-61",
                        null, null, 1);
        ctx.rateLimitRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, 1));
        AtomicInteger calls = new AtomicInteger();

        int rounds = orch.runRateLimitReauditRounds(ctx, (c, target, index, round) -> {
            calls.incrementAndGet();
            return null;
        }, Runnable::run, 1L, true, 2);

        assertEquals(0, rounds, "批次已取消，不进入补审轮");
        assertEquals(0, calls.get());
    }

    /** @RequiredArgsConstructor 生成的带参构造以全 null 实例化（构造参数均为引用类型）。 */
    @SuppressWarnings("unchecked")
    private HitDefectAuditOrchestrator newOrchestrator() {
        try {
            for (java.lang.reflect.Constructor<?> c : HitDefectAuditOrchestrator.class.getDeclaredConstructors()) {
                c.setAccessible(true);
                return (HitDefectAuditOrchestrator) c.newInstance(new Object[c.getParameterCount()]);
            }
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("反射构造 HitDefectAuditOrchestrator 失败", e);
        }
        throw new IllegalStateException("未找到构造器");
    }

    private HitDefectAuditOrchestrator.BatchDispatchContext newContext() {
        return new HitDefectAuditOrchestrator.BatchDispatchContext(
                HitDefectAuditOptions.defaults(61L),
                mock(HitDefectAuditProgressReporter.class),
                new Semaphore(4),
                "tester", 61L, 1L, "sess-1", "defect_audit", "project-61",
                null, null, 3);
    }
}
