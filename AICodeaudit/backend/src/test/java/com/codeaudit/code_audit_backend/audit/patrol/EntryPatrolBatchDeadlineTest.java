package com.codeaudit.code_audit_backend.audit.patrol;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 平台缺陷 #8（gold-diff dev1/dev2 实测 2026-11-12）：turn 帽×轮数×补跑在合法路径
 * 叠加致单批次数小时堵死执行器——批次级墙钟（deadline 计算 + 有界 join 超时取消）单测。
 */
class EntryPatrolBatchDeadlineTest {

    @Test
    void 批次deadline按并发扇出放大_禁用返回零() {
        long before = System.currentTimeMillis();
        long d = EntryPatrolOrchestrator.batchDeadlineMs(10, 3, 60);
        // ceil(10/3)=4 波 × 60s → [240s, 241s] 后
        assertTrue(d - before >= 240_000L && d - before <= 241_500L,
                "10 入口/并发3 应放大 4 波（实际 delta=" + (d - before) + "ms）");
        assertEquals(0L, EntryPatrolOrchestrator.batchDeadlineMs(10, 3, 0), "≤0 禁用");
        assertEquals(0L, EntryPatrolOrchestrator.batchDeadlineMs(0, 3, 60), "零入口禁用");
        assertEquals(0L, EntryPatrolOrchestrator.batchDeadlineMs(5, 3, -1), "负值禁用");
    }

    @Test
    void 有界join超时取消挂起任务() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<?> done = pool.submit(() -> { });   // 先完成（单线程池，须先提交先跑）
            Future<?> hung = pool.submit(() -> {
                try {
                    Thread.sleep(30_000L);   // 模拟流式停滞/轮次叠加的慢入口
                } catch (InterruptedException expected) {
                    Thread.currentThread().interrupt();
                }
            });
            done.get(5, TimeUnit.SECONDS);

            List<Future<?>> futures = new ArrayList<Future<?>>();
            futures.add(done);
            futures.add(hung);
            long deadline = System.currentTimeMillis() + 200L;

            long t0 = System.currentTimeMillis();
            int cancelled = EntryPatrolOrchestrator.joinWithDeadline(futures, deadline, 999L);

            assertTrue(System.currentTimeMillis() - t0 < 5_000L, "有界 join 不得被挂起任务无限拖延");
            assertEquals(1, cancelled, "挂起任务应被 cancel 计数（已完成的不计）");
            assertTrue(hung.isCancelled(), "挂起任务已被取消（中断传播）");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void deadline耗尽立即取消剩余任务() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<?> hung1 = pool.submit(() -> {
                try {
                    Thread.sleep(30_000L);
                } catch (InterruptedException expected) {
                    Thread.currentThread().interrupt();
                }
            });
            Future<?> hung2 = pool.submit(() -> {
                try {
                    Thread.sleep(30_000L);
                } catch (InterruptedException expected) {
                    Thread.currentThread().interrupt();
                }
            });
            List<Future<?>> futures = new ArrayList<Future<?>>();
            futures.add(hung1);
            futures.add(hung2);
            // deadline 已过期：所有剩余任务立即 cancel，不再等待
            int cancelled = EntryPatrolOrchestrator.joinWithDeadline(
                    futures, System.currentTimeMillis() - 1, 999L);
            assertTrue(cancelled >= 1, "过期 deadline 至少取消在跑任务（实际 " + cancelled + "）");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void 禁用时无界直通旧行为() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<?> quick = pool.submit(() -> { });
            List<Future<?>> futures = new ArrayList<Future<?>>();
            futures.add(quick);
            assertEquals(0, EntryPatrolOrchestrator.joinWithDeadline(futures, 0L, 1L),
                    "deadline=0 走无界直通，完成任务不取消");
        } finally {
            pool.shutdownNow();
        }
    }
}
