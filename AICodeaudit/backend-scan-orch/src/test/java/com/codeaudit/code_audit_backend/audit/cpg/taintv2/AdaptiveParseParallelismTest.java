package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** TODO-137 §6：三层信号（CPU/数量/内存档）+ 批间 AIMD 反馈的穷举单测（断言机器无关化）。 */
class AdaptiveParseParallelismTest {

    private static final long HEAP_HEALTHY = 80L;

    /** 本机三层全开时的解析结果（数量档非瓶颈、内存档非瓶颈时的口径）。 */
    private static int machineCeiling(TaintTrackingProperties properties) {
        int coresTier = Math.max(1, Runtime.getRuntime().availableProcessors() / 2);
        int cap = properties.resolvedParallelism();
        return Math.max(1, Math.min(coresTier, cap));
    }

    @Test
    void countTierDominatesForSmallItemCounts() {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(4);
        AdaptiveParseParallelism adaptive =
                new AdaptiveParseParallelism(properties, () -> HEAP_HEALTHY);

        int ceiling = machineCeiling(properties);
        // 每线程至少 4 项：1~4 项 → 1 路；大数量 → 机器上限（cores/2 与硬顶的较小者）
        assertEquals(1, adaptive.resolve(1, AdaptiveParseParallelism.DEFAULT_AVG_ITEM_CHARS));
        assertEquals(1, adaptive.resolve(3, AdaptiveParseParallelism.DEFAULT_AVG_ITEM_CHARS));
        assertEquals(ceiling, adaptive.resolve(16, AdaptiveParseParallelism.DEFAULT_AVG_ITEM_CHARS));
        assertEquals(ceiling, adaptive.resolve(100, AdaptiveParseParallelism.DEFAULT_AVG_ITEM_CHARS));
    }

    @Test
    void memTierCompressesParallelismForLargeItems() {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(4);
        // 预算 1MB：均值 256KB → 内存档 4；均值 512KB → 内存档 2（机器上限 ≥2 时生效）
        properties.setParseInflightCharsBudget(1024L * 1024L);
        AdaptiveParseParallelism adaptive =
                new AdaptiveParseParallelism(properties, () -> HEAP_HEALTHY);

        int ceiling = machineCeiling(properties);
        assertEquals(Math.min(4, ceiling), adaptive.resolve(100, 256L * 1024L));
        assertEquals(Math.min(2, ceiling), adaptive.resolve(100, 512L * 1024L));
        // 均值超过预算 → 内存档压到 1（保底不饿死）
        assertEquals(1, adaptive.resolve(100, 4L * 1024L * 1024L));
    }

    @Test
    void hardCapClampsResolvedParallelism() {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(2);
        AdaptiveParseParallelism adaptive =
                new AdaptiveParseParallelism(properties, () -> HEAP_HEALTHY);
        // 数量档给 5，硬顶 2 压到 2
        assertEquals(2, adaptive.resolve(100, AdaptiveParseParallelism.DEFAULT_AVG_ITEM_CHARS));
        // 关闭自适应的回退值 = resolvedParallelism()（现状行为）
        assertEquals(properties.resolvedParallelism(), adaptive.fallback());
    }

    @Test
    void aimdHalvesOnHeapPressureAndRecoversSlowly() {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(4);

        AdaptiveParseParallelism underPressure =
                new AdaptiveParseParallelism(properties, () -> 10L); // < 15% 堆余量
        int initial = underPressure.resolveInitial(100);
        assertTrue(initial >= 1);
        int halved = underPressure.nextBatch(90, 256L * 1024L);
        assertEquals(Math.max(1, initial / 2), halved);
        // 连续压力下最低压到 1（保底不饿死）
        assertEquals(1, underPressure.nextBatch(90, 256L * 1024L));

        AdaptiveParseParallelism healthy =
                new AdaptiveParseParallelism(properties, () -> HEAP_HEALTHY);
        int start = healthy.resolveInitial(100);
        int p1 = healthy.nextBatch(96, 256L * 1024L); // 健康 1：streak=1，不动
        int p2 = healthy.nextBatch(92, 256L * 1024L); // 健康 2：+1 回升
        assertEquals(start, p1);
        assertTrue(p2 >= p1, "连续健康批应回升（" + p1 + " → " + p2 + "）");
        assertTrue(p2 <= Math.min(start + 1, machineCeiling(properties)), "回升不超过三层最小值与硬顶");
    }

    @Test
    void adaptiveDisabledMatchesLegacyResolvedParallelism() {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(4);
        AdaptiveParseParallelism adaptive =
                new AdaptiveParseParallelism(properties, () -> 5L); // 堆余量极低也不影响回退值
        assertEquals(properties.resolvedParallelism(), adaptive.fallback());
    }
}
