package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * TODO-126 批末断流补审轮：STREAM_ERROR/瞬态失败码识别、与限流轮的队列隔离、
 * 恢复计数分流（reattachRecovered → streamErrorRecovered）与轮次行为（假派发器直驱）。
 */
class StreamErrorReauditTest {

    // ---- isStreamErrorReauditable：断流/瞬态/超时/5xx 参与，确定性失败排除 ----

    @Test
    void streamErrorCodesAreReauditable() {
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable(ErrorCode.LLM_STREAM_ERROR.getCode()),
                "STREAM_ERROR（空响应/未归类流中断）是补审主体");
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable(ErrorCode.LLM_TRANSIENT.getCode()),
                "TRANSIENT（网络瞬断）");
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable(ErrorCode.LLM_TIMEOUT.getCode()));
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable(ErrorCode.AUDIT_TIMEOUT.getCode()));
        // 2026-12-04（批次 #229）：空响应多数是墙钟超时合成中断后的「流无产出」，
        // 与 STREAM_ERROR 同源——不补审会让整组会话失败并连锁触发 INV-1 守门失败
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable(
                        ErrorCode.AUDIT_MODEL_EMPTY_RESPONSE.getCode()),
                "model_empty_response 应进断流补审轮");
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable("HTTP_502"), "上游 5xx 可重试");
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable("HTTP_503"));
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable("HTTP_504"));
        assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable("HTTP_408"), "请求超时可重试");
    }

    @Test
    void deterministicFailuresAreExcluded() {
        // 限流语义归 429 轮负责，不重复进断流轮
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable("HTTP_429"));
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable(ErrorCode.RATE_LIMITED.getCode()));
        // 配额/引擎配置类：充值与改配置才能解决
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable(ErrorCode.LLM_QUOTA_EXHAUSTED.getCode()));
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable(ErrorCode.LLM_ENGINE_ERROR.getCode()));
        // 确定性 4xx 与空码
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable("HTTP_400"));
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable("HTTP_401"));
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable(null));
        assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable(""));
    }

    @Test
    void rateLimitAndStreamQueuesAreDisjointByCode() {
        // 同一失败码只会进一个队列：限流码不进断流队列，断流码不是限流码
        for (String code : new String[]{"HTTP_429", ErrorCode.RATE_LIMITED.getCode()}) {
            assertTrue(HitDefectAuditOrchestrator.isRateLimitErrorCode(code));
            assertFalse(HitDefectAuditOrchestrator.isStreamErrorReauditable(code));
        }
        for (String code : new String[]{ErrorCode.LLM_STREAM_ERROR.getCode(), ErrorCode.LLM_TRANSIENT.getCode()}) {
            assertFalse(HitDefectAuditOrchestrator.isRateLimitErrorCode(code));
            assertTrue(HitDefectAuditOrchestrator.isStreamErrorReauditable(code));
        }
    }

    // ---- runReauditRounds（断流轮）：恢复计数分流与轮次行为 ----

    @Test
    void streamReauditRecoversAndSplitsCounter() {
        HitDefectAuditOrchestrator orch = newOrchestrator();
        AiAuditLogService logService = mock(AiAuditLogService.class);
        ReflectionTestUtils.setField(orch, "aiAuditLogService", logService);
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext();
        ctx.streamErrorRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, 1));
        ctx.failed.set(1);
        AtomicInteger calls = new AtomicInteger();

        int rounds = orch.runReauditRounds(ctx, ctx.streamErrorRequeue,
                HitDefectAuditOrchestrator.REAUDIT_CLASS_STREAM_ERROR,
                ctx.streamErrorRecovered,
                (c, target, index, round) -> {
                    calls.incrementAndGet();
                    if (round == 1) {
                        // 第 1 轮仍断流：回灌断流队列
                        c.streamErrorRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, index));
                        return null;
                    }
                    // 第 2 轮救回：真实 dispatchOneTarget 成功分支语义
                    c.failed.decrementAndGet();
                    c.reattachRecovered.incrementAndGet();
                    c.processed.incrementAndGet();
                    return null;
                }, Runnable::run, 1L, true, 3);

        assertEquals(2, rounds, "第 1 轮仍断流、第 2 轮救回");
        assertEquals(2, calls.get());
        assertEquals(0, ctx.streamErrorRequeue.size(), "救回后无残留");
        // 恢复计数分流：断流轮的救回计入 streamErrorRecovered，不污染限流计数
        assertEquals(1, ctx.streamErrorRecovered.get());
        assertEquals(0, ctx.rateLimitRecovered.get());
        assertEquals(1, ctx.reattachRecovered.get());
        assertEquals(0, ctx.failed.get());
        assertEquals(1, ctx.processed.get());
        verify(logService, times(4)).record(any());
    }

    @Test
    void streamReauditStopsAtMaxRounds() {
        HitDefectAuditOrchestrator orch = newOrchestrator();
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext();
        ctx.streamErrorRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, 1));
        ctx.failed.set(1);

        int rounds = orch.runReauditRounds(ctx, ctx.streamErrorRequeue,
                HitDefectAuditOrchestrator.REAUDIT_CLASS_STREAM_ERROR,
                ctx.streamErrorRecovered,
                (c, target, index, round) -> {
                    c.streamErrorRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, index));
                    return null;
                }, Runnable::run, 1L, true, 2);

        assertEquals(2, rounds, "轮数耗尽即止");
        assertEquals(1, ctx.streamErrorRequeue.size(), "仍断流目标留在队列（终态失败，聚合兜人工复核）");
        assertEquals(0, ctx.streamErrorRecovered.get());
        assertEquals(1, ctx.failed.get(), "未救回，failed 保持");
    }

    @Test
    void streamReauditDisabledSkipsEntirely() {
        HitDefectAuditOrchestrator orch = newOrchestrator();
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext();
        ctx.streamErrorRequeue.add(new HitDefectAuditOrchestrator.RequeueEntry(null, 1));
        AtomicInteger calls = new AtomicInteger();

        int rounds = orch.runReauditRounds(ctx, ctx.streamErrorRequeue,
                HitDefectAuditOrchestrator.REAUDIT_CLASS_STREAM_ERROR,
                ctx.streamErrorRecovered,
                (c, target, index, round) -> {
                    calls.incrementAndGet();
                    return null;
                }, Runnable::run, 1L, false, 3);

        assertEquals(0, rounds);
        assertEquals(0, calls.get());
        assertEquals(1, ctx.streamErrorRequeue.size());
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
