package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AiAuditConcurrencyGovernor AIMD + 延迟感知探测单测。
 * 假时钟 + 固定环境样本，决策逻辑确定性验证。
 */
class AiAuditConcurrencyGovernorTest {

    /** 可控时钟与固定环境样本的 governor（min=2 max=8 initial=4 阈值同线上默认）。 */
    private static final class FixedEnvGovernor extends AiAuditConcurrencyGovernor {
        private volatile EnvSample sample = new EnvSample(0.10, 0.10);
        private final AtomicLong fakeClock;

        static FixedEnvGovernor create(boolean latencyAware) {
            // 时钟先于 super() 构造完成（实例字段在 super() 前不可引用）
            return new FixedEnvGovernor(new AtomicLong(1_000_000L), latencyAware);
        }

        private FixedEnvGovernor(AtomicLong clock, boolean latencyAware) {
            super(null, clock::get);
            this.fakeClock = clock;
            configureForTest(true, 2, 8, 4, 0.85, 0.70, 0.85, 2,
                    latencyAware, 3, 180000L, 0.08, 0.40, 300000L);
        }

        void advance(long ms) {
            fakeClock.addAndGet(ms);
        }

        void setSample(double cpu, double heap) {
            this.sample = new EnvSample(cpu, heap);
        }

        @Override
        protected EnvSample sampleEnvironment() {
            return sample;
        }
    }

    // ── 批次生命周期与静态语义 ────────────────────────────────────────

    @Test
    void batchStartResetsPermitsToInitialAndClampsHint() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        Semaphore semaphore = governor.onBatchStart(61L, "s1", 0);
        assertEquals(4, semaphore.availablePermits());
        assertEquals(4, governor.currentConcurrency());

        governor.onBatchEnd();
        Semaphore clampedHigh = governor.onBatchStart(61L, "s2", 100);
        assertEquals(8, clampedHigh.availablePermits());
        governor.onBatchEnd();
        Semaphore clampedLow = governor.onBatchStart(61L, "s3", 1);
        assertEquals(2, clampedLow.availablePermits());
        governor.onBatchEnd();

        Semaphore again = governor.onBatchStart(61L, "s4", 0);
        assertSame(clampedLow, again);
        governor.onBatchEnd();
    }

    @Test
    void noAdjustmentWithoutActiveBatch() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.setSample(0.95, 0.95);
        governor.onRateLimitRetry("429 rate limit");
        governor.evaluate();
        assertEquals(0, governor.currentConcurrency());
    }

    // ── 硬信号降档 ──────────────────────────────────────────────

    @Test
    void cpuHighDecreasesByOne() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 0);
        governor.setSample(0.90, 0.10);
        governor.adjustOnce("test");
        assertEquals(3, governor.currentConcurrency());
        governor.onBatchEnd();
    }

    @Test
    void heapHighDecreasesByOne() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 0);
        governor.setSample(0.10, 0.90);
        governor.adjustOnce("test");
        assertEquals(3, governor.currentConcurrency());
        governor.onBatchEnd();
    }

    @Test
    void rateLimitHalvesImmediatelyWithFloorAndCooldown() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 100); // 8
        governor.onRateLimitRetry("429 too many requests");
        assertEquals(4, governor.currentConcurrency());
        governor.onRateLimitRetry("429 too many requests");
        assertEquals(2, governor.currentConcurrency());
        governor.onRateLimitRetry("429 too many requests");
        assertEquals(2, governor.currentConcurrency());
        // 限流后进入冷却：健康评估 + 完成样本也不再立即加档
        governor.advance(1000);
        governor.onDefectComplete(1000);
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(2, governor.currentConcurrency());
        governor.onBatchEnd();
    }

    @Test
    void decreaseNotBelowMinAndAffectsAvailablePermits() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        Semaphore semaphore = governor.onBatchStart(61L, "s", 2); // min=2
        governor.setSample(0.90, 0.10);
        governor.adjustOnce("test");
        assertEquals(2, governor.currentConcurrency());
        assertEquals(2, semaphore.availablePermits());
        governor.onBatchEnd();
    }

    @Test
    void overlappingBatchesShareBudgetAndLastBatchEndStopsAdjustment() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(false);
        Semaphore first = governor.onBatchStart(61L, "s1", 0);
        Semaphore second = governor.onBatchStart(62L, "s2", 0);
        assertSame(first, second);
        assertEquals(4, governor.currentConcurrency());

        governor.setSample(0.90, 0.10);
        governor.adjustOnce("test");
        assertEquals(3, governor.currentConcurrency());

        governor.onBatchEnd();
        governor.setSample(0.10, 0.10);
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(4, governor.currentConcurrency());

        governor.onBatchEnd();
        governor.adjustOnce("test");
        assertEquals(4, governor.currentConcurrency());
    }

    // ── 纯 AIMD（延迟感知关闭）：健康连击盲加 ───────────────────────

    @Test
    void blindGrowStreakAndCeilingWithoutLatencyAwareness() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(false);
        governor.onBatchStart(61L, "s", 0);
        governor.adjustOnce("test"); // 健康 1 次：不加
        assertEquals(4, governor.currentConcurrency());
        governor.adjustOnce("test"); // 健康 2 次：+1
        assertEquals(5, governor.currentConcurrency());
        governor.onBatchEnd();

        // 上限：initial=max=8 时不越界
        FixedEnvGovernor capped = FixedEnvGovernor.create(false);
        capped.onBatchStart(61L, "s", 100);
        capped.adjustOnce("test");
        capped.adjustOnce("test");
        capped.adjustOnce("test");
        assertEquals(8, capped.currentConcurrency());
        capped.onBatchEnd();
    }

    // ── 延迟感知探测 ────────────────────────────────────────────

    @Test
    void latencyAwareGrowRequiresCompletionSamples() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 0);
        // 无任何完成样本：健康评估不盲加
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(4, governor.currentConcurrency());
        governor.onBatchEnd();
    }

    @Test
    void probeKeptWhenThroughputGainsAndLatencyStable() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        Semaphore semaphore = governor.onBatchStart(61L, "s", 0);
        // 建立基线：60 秒 2 个完成（2 个/分），耗时 1000ms
        governor.onDefectComplete(1000);
        governor.advance(30000);
        governor.onDefectComplete(1000);
        governor.advance(30000);
        // 健康两次 → 开探测 4→5
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(5, governor.currentConcurrency());
        assertEquals(5, semaphore.availablePermits()); // 无在途时许可=容量
        // 探测期：30 秒 3 个完成（6 个/分，增益 3 倍），耗时仍 1000ms → 保留
        governor.onDefectComplete(1000);
        governor.advance(10000);
        governor.onDefectComplete(1000);
        governor.advance(10000);
        governor.onDefectComplete(1000);
        assertEquals(5, governor.currentConcurrency());
        assertFalse((Boolean) ((java.util.Map) governor.snapshot().get("probe")).get("active"));
        governor.onBatchEnd();
    }

    @Test
    void probeRevertedWhenLatencyDegrades() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 0);
        // 基线：耗时 1000ms
        governor.onDefectComplete(1000);
        governor.advance(20000);
        governor.onDefectComplete(1000);
        governor.advance(20000);
        governor.onDefectComplete(1000);
        governor.advance(20000);
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(5, governor.currentConcurrency());
        // 探测期吞吐足够但耗时劣化 5 倍 → 回退 + 冷却
        governor.onDefectComplete(5000);
        governor.advance(5000);
        governor.onDefectComplete(5000);
        governor.advance(5000);
        governor.onDefectComplete(5000);
        assertEquals(4, governor.currentConcurrency());
        assertTrue((Boolean) ((java.util.Map) governor.snapshot().get("probe")).get("cooldownActive"));
        // 冷却期内健康 + 快样本也不加档
        governor.onDefectComplete(1000);
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(4, governor.currentConcurrency());
        // 冷却结束（300s）后恢复探测能力
        governor.advance(300000);
        governor.onDefectComplete(1000);
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(5, governor.currentConcurrency());
        governor.onBatchEnd();
    }

    @Test
    void probeRevertedWhenThroughputFlat() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 0);
        // 基线：30 秒 6 个完成（12 个/分）
        for (int i = 0; i < 6; i++) {
            governor.onDefectComplete(1000);
            governor.advance(5000);
        }
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(5, governor.currentConcurrency());
        // 探测期：60 秒 3 个完成（3 个/分，吞吐腰斩）→ 回退
        for (int i = 0; i < 3; i++) {
            governor.onDefectComplete(1000);
            governor.advance(20000);
        }
        assertEquals(4, governor.currentConcurrency());
        governor.onBatchEnd();
    }

    @Test
    void probeTimeoutWithZeroSamplesRevertsAndCoolsDown() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 0);
        governor.onDefectComplete(1000);
        governor.advance(30000);
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(5, governor.currentConcurrency());
        // 探测期无任何完成且超时（>180s）→ 保守回退
        governor.advance(200000);
        governor.adjustOnce("test");
        assertEquals(4, governor.currentConcurrency());
        assertTrue((Boolean) ((java.util.Map) governor.snapshot().get("probe")).get("cooldownActive"));
        governor.onBatchEnd();
    }

    @Test
    void rateLimitCancelsActiveProbe() {
        FixedEnvGovernor governor = FixedEnvGovernor.create(true);
        governor.onBatchStart(61L, "s", 0);
        governor.onDefectComplete(1000);
        governor.advance(30000);
        governor.adjustOnce("test");
        governor.adjustOnce("test");
        assertEquals(5, governor.currentConcurrency());
        // 探测中被限流：直接减半到 2（低于探测起点 4），探测取消
        governor.onRateLimitRetry("您的账户已达到速率限制，请您控制请求频率");
        assertEquals(2, governor.currentConcurrency());
        assertFalse((Boolean) ((java.util.Map) governor.snapshot().get("probe")).get("active"));
        governor.onBatchEnd();
    }

    // ── ResizableSemaphore 语义 ─────────────────────────────────

    @Test
    void resizableSemaphoreShrinkAccountsForInFlightPermits() throws Exception {
        AiAuditConcurrencyGovernor.ResizableSemaphore semaphore =
                new AiAuditConcurrencyGovernor.ResizableSemaphore(4);
        semaphore.acquire(4);
        assertEquals(0, semaphore.availablePermits());
        semaphore.shrink(2);
        assertEquals(-2, semaphore.availablePermits());
        semaphore.release();
        assertEquals(-1, semaphore.availablePermits());
        semaphore.release();
        assertEquals(0, semaphore.availablePermits());
        org.junit.jupiter.api.Assertions.assertFalse(semaphore.tryAcquire());
        semaphore.release();
        assertEquals(1, semaphore.availablePermits());
        assertTrue(semaphore.tryAcquire());
        assertEquals(0, semaphore.availablePermits());
    }

    @Test
    void growWithInFlightPermitsKeepsCapacityExact() throws Exception {
        FixedEnvGovernor governor = FixedEnvGovernor.create(false);
        Semaphore semaphore = governor.onBatchStart(61L, "s", 0); // 初始 4
        semaphore.acquire(4); // 4 个在途全部占用
        governor.adjustOnce("test");
        governor.adjustOnce("test"); // 连续健康 2 次 → 5
        assertEquals(5, governor.currentConcurrency());
        // 容量精确等于 5：在途 4 → 可用 1（旧实现按 available 差值补发会泄漏成可用 5）
        assertEquals(1, semaphore.availablePermits());
        governor.onBatchEnd();
    }
}
