package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import java.util.function.LongSupplier;

/**
 * TODO-137 §6：三层信号自适应并行度解析。原则"池固定、每次调用自适应"——
 * 实际并发度 = min(CPU 档, 数量档, 内存档)，clamp 到既有 parallelism 硬顶；
 * 批间用轻量 AIMD 反馈（堆余量低减半、健康回升 +1）。
 *
 * <p>纯函数 + 可注入的堆余量采样（{@link LongSupplier} 返回 freeMemory/maxMemory 比值 ×10000，
 * 测试免真的吃内存）。无状态部分（{@link #resolve}）可穷举单测。</p>
 */
final class AdaptiveParseParallelism {

    /** 首批均值未定时使用的保守单类均值估计（字符）。 */
    static final long DEFAULT_AVG_ITEM_CHARS = 256L * 1024L;

    /** 堆余量采样值低于该阈值（百分比）时并行度减半。 */
    static final int HEAP_PRESSURE_THRESHOLD_PERCENT = 15;

    private final TaintTrackingProperties properties;
    private final LongSupplier freeHeapPercent;
    private final int hardCap;
    private final int coresTier;

    /** AIMD 批间状态：当前并行度与连续健康批计数。 */
    private int current;
    private int healthyStreak;

    AdaptiveParseParallelism(TaintTrackingProperties properties, LongSupplier freeHeapPercent) {
        this.properties = properties;
        this.freeHeapPercent = freeHeapPercent;
        this.hardCap = properties.resolvedParallelism();
        this.coresTier = Math.max(1, Runtime.getRuntime().availableProcessors() / 2);
        this.current = hardCap;
        this.healthyStreak = 0;
    }

    /** 生产用：真实堆余量采样（freeMemory/maxMemory ×10000）。 */
    static LongSupplier heapSampler() {
        return new LongSupplier() {
            @Override
            public long getAsLong() {
                long max = Runtime.getRuntime().maxMemory();
                return max <= 0 ? 10000 : Runtime.getRuntime().freeMemory() * 10000 / max;
            }
        };
    }

    /**
     * 解析并行度（纯函数部分）。链派发场景 avgItemChars 传
     * {@link #DEFAULT_AVG_ITEM_CHARS}（链均字符未知，内存档退化为不主动压低）。
     */
    int resolve(int itemCount, long avgItemChars) {
        int countTier = Math.max(1, ceilDiv(itemCount, Math.max(1, properties.getParseMinItemsPerThread())));
        long avg = Math.max(1, avgItemChars);
        int memTier = (int) Math.max(1, properties.getParseInflightCharsBudget() / avg);
        int resolved = Math.min(coresTier, Math.min(countTier, memTier));
        return Math.max(1, Math.min(resolved, hardCap));
    }

    /** 首批并行度：三层解析 + 记为 AIMD 起点。 */
    int resolveInitial(int itemCount) {
        current = resolve(itemCount, DEFAULT_AVG_ITEM_CHARS);
        healthyStreak = 0;
        return current;
    }

    /**
     * 批间反馈（轻量 AIMD）：堆余量 &lt; 15% → 减半并清健康计数；连续两批健康 → +1 回升
     * （不超过三层最小值与硬顶）。返回下一批并行度。
     */
    int nextBatch(int remainingItems, long observedAvgChars) {
        long heapPercent = freeHeapPercent.getAsLong();
        if (heapPercent < HEAP_PRESSURE_THRESHOLD_PERCENT) {
            current = Math.max(1, current / 2);
            healthyStreak = 0;
            return current;
        }
        healthyStreak++;
        if (healthyStreak >= 2) {
            int tierFloor = resolve(remainingItems, observedAvgChars);
            current = Math.min(tierFloor, Math.min(hardCap, current + 1));
        }
        return current;
    }

    /** 自适应关闭时的回退值（与现状 resolvedParallelism() 一致）。 */
    int fallback() {
        return hardCap;
    }

    private static int ceilDiv(int value, int divisor) {
        return (value + divisor - 1) / divisor;
    }
}
