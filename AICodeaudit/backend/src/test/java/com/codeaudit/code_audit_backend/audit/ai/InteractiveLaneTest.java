package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.utils.LogUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 点名审计独立通道：用户在页面上对单个/少数几个缺陷点「发起 AI 审计」时，不与批次共用线程池和并发许可。
 * 实测（批次 #250 在跑时点名 #162693）：批次占满 8 根池线程（4 路在流式等模型、4 路在等并发许可），
 * 点名的目标在池队列里排了 13 分 31 秒才开跑，期间页面一直显示「正在检查 Agent 就绪」。
 */
class InteractiveLaneTest {

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    private static HitDefectAuditOptions named(Long... ids) {
        return HitDefectAuditOptions.builder().defectIds(Arrays.asList(ids)).build();
    }

    @Test
    void 点名且目标不多才走独立通道() {
        assertTrue(HitDefectAuditOrchestrator.isInteractiveLane(named(162693L), 1), "单个缺陷点名");
        assertTrue(HitDefectAuditOrchestrator.isInteractiveLane(named(1L, 2L),
                HitDefectAuditOrchestrator.INTERACTIVE_LANE_MAX_TARGETS), "目标数上限含边界");
        assertFalse(HitDefectAuditOrchestrator.isInteractiveLane(named(1L, 2L),
                HitDefectAuditOrchestrator.INTERACTIVE_LANE_MAX_TARGETS + 1), "目标数超上限：仍走批次通道");
        assertFalse(HitDefectAuditOrchestrator.isInteractiveLane(
                HitDefectAuditOptions.builder().build(), 3), "不点名的常规批次");
        assertFalse(HitDefectAuditOrchestrator.isInteractiveLane(
                HitDefectAuditOptions.builder().defectIds(Collections.singletonList(1L)).pausedPathsOnly(true).build(), 1),
                "挂起续跑是成批点名：仍走批次通道");
        assertFalse(HitDefectAuditOrchestrator.isInteractiveLane(named(1L), 0), "没有目标");
        assertFalse(HitDefectAuditOrchestrator.isInteractiveLane(null, 1));
    }

    @Test
    void 批次线程池被占满时_点名审计的执行器照常开跑_且沿用提交线程的操作人() throws Exception {
        HitDefectAuditOrchestrator orchestrator = new HitDefectAuditOrchestrator(
                null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, null, null, null);
        ExecutorService saturated = Executors.newSingleThreadExecutor();
        CountDownLatch free = new CountDownLatch(1);
        try {
            // 批次线程池的唯一线程被一个长任务占住（模拟在跑的批次）
            CountDownLatch occupying = new CountDownLatch(1);
            saturated.execute(() -> {
                occupying.countDown();
                try {
                    free.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(occupying.await(5, TimeUnit.SECONDS));

            ReflectionTestUtils.setField(orchestrator, "batchExecutor", saturated);

            CountDownLatch onBatchLane = new CountDownLatch(1);
            orchestrator.targetExecutor(false).execute(onBatchLane::countDown);
            assertFalse(onBatchLane.await(300, TimeUnit.MILLISECONDS), "批次通道的任务在排队");

            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("alice", "n/a", Collections.emptyList()));
            CountDownLatch onInteractiveLane = new CountDownLatch(1);
            AtomicReference<String> threadName = new AtomicReference<String>();
            AtomicReference<String> operator = new AtomicReference<String>();
            orchestrator.targetExecutor(true).execute(() -> {
                threadName.set(Thread.currentThread().getName());
                operator.set(LogUtils.resolveUsername());
                onInteractiveLane.countDown();
            });
            assertTrue(onInteractiveLane.await(5, TimeUnit.SECONDS), "点名审计不该被批次线程池阻塞");
            assertTrue(threadName.get().startsWith("ai-audit-interactive-"),
                    "应跑在点名审计专用线程上，实际：" + threadName.get());
            assertEquals("alice", operator.get(), "独立通道同样带操作人传递");
        } finally {
            free.countDown();
            saturated.shutdownNow();
        }
    }
}
