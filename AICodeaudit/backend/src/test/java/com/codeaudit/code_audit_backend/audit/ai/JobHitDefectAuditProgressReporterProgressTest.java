package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.BeanUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 批量审计进度回退（2026-12-17，项目 64 批次 #246 实例：并发 4 / 总数 8，派发序号
 * 1,2,4,5 → 6 → 3 → 8 → 7，任务百分比随最后一个上报的序号在 73%→39%、95%→84% 间来回跳）。
 * 百分比不再取 processing 的派发序号，改由 onCompleted 的完成数口径单调推进；
 * 任务行读-改-写串行化，并发结算不丢计数。
 */
class JobHitDefectAuditProgressReporterProgressTest {

    /** 模拟逐次独立事务的行存储：findById 给副本、save 写回副本——并发丢更新可被观测。 */
    private static final class JobStore {
        private AiAuditBatchJob row = new AiAuditBatchJob();
        private final AtomicInteger saveCount = new AtomicInteger();

        AiAuditBatchJob row() {
            return row;
        }

        AiAuditBatchJobRepository repo() {
            AiAuditBatchJobRepository repo = mock(AiAuditBatchJobRepository.class);
            when(repo.findById(any())).thenAnswer(inv -> Optional.of(copy(row)));
            doAnswer(inv -> {
                AiAuditBatchJob incoming = inv.getArgument(0);
                saveCount.incrementAndGet();
                // 拉宽读-改-写窗口：未串行化时并发结算的丢更新可稳定复现
                try {
                    Thread.sleep(2);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                row = copy(incoming);
                return incoming;
            }).when(repo).save(any(AiAuditBatchJob.class));
            return repo;
        }

        private static AiAuditBatchJob copy(AiAuditBatchJob src) {
            AiAuditBatchJob dst = new AiAuditBatchJob();
            BeanUtils.copyProperties(src, dst);
            return dst;
        }
    }

    private static HitDefectAuditSavedPayload saved() {
        return HitDefectAuditSavedPayload.builder()
                .defectId(1L)
                .aiAuditConclusion("存在漏洞")
                .build();
    }

    @Test
    void dispatchIndexNeverDrivesPercentAndCompletedAdvancesMonotonically() {
        JobStore store = new JobStore();
        HitDefectAuditProgressReporter delegate = mock(HitDefectAuditProgressReporter.class);
        JobHitDefectAuditProgressReporter reporter = new JobHitDefectAuditProgressReporter(
                246L, store.repo(), new AtomicBoolean(false));
        reporter.addDelegate(delegate);

        // 阶段事件只广播透传，不再逐阶段读改写任务行
        reporter.onPathProcessing(2, 8, 162687L, "extracting", 11L, 1, 1, "k2");
        reporter.onProcessing(3, 8, 162688L, "llm");
        assertEquals(0, store.saveCount.get());

        reporter.onStats(8, Collections.emptyMap(), 8, 8);
        assertEquals(Integer.valueOf(5), store.row().getProgressPercent());

        // 复现 #246 的派发序号交错（含批末补审轮沿用主轮原序号 3）
        int[] dispatchOrder = {1, 2, 4, 5, 6, 3, 8, 7};
        for (int idx : dispatchOrder) {
            reporter.onPathProcessing(idx, 8, (162685L + idx), "llm", (long) idx, idx, 8, "k" + idx);
        }
        reporter.onProcessing(3, 8, 162688L, "llm");
        assertEquals(Integer.valueOf(5), store.row().getProgressPercent(),
                "派发序号不得推进/回退百分比");

        // 结算进度按完成数单调推进
        List<Integer> observed = new ArrayList<>();
        int previous = 5;
        for (int completed = 1; completed <= 8; completed++) {
            reporter.onCompleted(completed, 8);
            int pct = store.row().getProgressPercent();
            assertTrue(pct >= previous, "完成数 " + completed + " 时进度回退：" + previous + " → " + pct);
            observed.add(pct);
            previous = pct;
        }
        assertEquals(Integer.valueOf(73), observed.get(5), "6/8 完成应为 73%（对应 #246 行里的 84% 是序号 7 的值）");
        assertEquals(Integer.valueOf(95), observed.get(7), "全部结算封顶 95%，100% 留给终态");
        assertEquals(Integer.valueOf(73), JobHitDefectAuditProgressReporter.completedPercent(6, 8));
        assertEquals(Integer.valueOf(84), JobHitDefectAuditProgressReporter.completedPercent(7, 8));
        assertEquals(Integer.valueOf(95), JobHitDefectAuditProgressReporter.completedPercent(99, 8),
                "补审轮重复结算封顶到总量");

        // 全部结算后补审轮再次上报低序号：进度不动
        reporter.onPathProcessing(3, 8, 162688L, "llm", 13L, 3, 8, "k3");
        reporter.onCompleted(8, 8);
        assertEquals(Integer.valueOf(95), store.row().getProgressPercent());

        reporter.onDone(HitDefectAuditBatchResult.builder()
                .total(8).processed(6).skippedCount(0).failedCount(2).status("done").build());
        assertEquals(Integer.valueOf(100), store.row().getProgressPercent());

        // 完成数同步广播给 SSE 订阅方（前端直连进度条的推进源）
        verify(delegate).onCompleted(6, 8);
        verify(delegate, times(2)).onCompleted(8, 8);
    }

    @Test
    void concurrentSettlementsDoNotLoseCountsOrRegressPercent() throws Exception {
        JobStore store = new JobStore();
        JobHitDefectAuditProgressReporter reporter = new JobHitDefectAuditProgressReporter(
                247L, store.repo(), new AtomicBoolean(false));
        reporter.onStats(16, Collections.emptyMap(), 16, 16);

        int workers = 16;
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        List<java.util.concurrent.Future<?>> futures = new ArrayList<>();
        for (int i = 1; i <= workers; i++) {
            final int completed = i;
            futures.add(pool.submit(() -> {
                start.await();
                reporter.onSaved(saved());
                reporter.onCompleted(completed, workers);
                return null;
            }));
        }
        start.countDown();
        for (java.util.concurrent.Future<?> f : futures) {
            f.get(30, TimeUnit.SECONDS);
        }
        pool.shutdownNow();

        assertEquals(Integer.valueOf(workers), store.row().getProcessedCount(),
                "并发结算丢更新：完成计数应恰好 16");
        assertEquals(Integer.valueOf(95), store.row().getProgressPercent());
    }

    @Test
    void pausedDoneKeepsBreakpointPercent() {
        JobStore store = new JobStore();
        JobHitDefectAuditProgressReporter reporter = new JobHitDefectAuditProgressReporter(
                248L, store.repo(), new AtomicBoolean(false));
        reporter.onStats(4, Collections.emptyMap(), 4, 4);
        reporter.onCompleted(1, 4);
        reporter.onCompleted(2, 4);
        reporter.onDone(HitDefectAuditBatchResult.builder()
                .total(4).processed(2).pausedCount(2).status("paused").build());

        assertEquals(AiAuditBatchJob.JobStatus.paused, store.row().getStatus());
        assertEquals(Integer.valueOf(50), store.row().getProgressPercent(),
                "熔断挂起收批：进度停在断点，不置 100");
    }

    @Test
    void completedPercentCoversBoundaryCases() {
        assertEquals(0, JobHitDefectAuditProgressReporter.completedPercent(0, 0));
        assertEquals(5, JobHitDefectAuditProgressReporter.completedPercent(0, 8));
        assertEquals(95, JobHitDefectAuditProgressReporter.completedPercent(8, 8));
    }
}
