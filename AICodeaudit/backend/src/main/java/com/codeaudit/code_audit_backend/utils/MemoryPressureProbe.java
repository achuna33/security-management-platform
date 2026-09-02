package com.codeaudit.code_audit_backend.utils;

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryUsage;
import java.util.List;

/**
 * 堆内存水位探针（内存优化阶段 3 / 方案 §3.2）。
 *
 * <p><b>为什么不用 {@code Runtime.totalMemory() - freeMemory()}</b>：
 * 该差值包含<b>尚未回收的垃圾</b>，并非存活对象大小。在 G1 下，堆里通常积压着大量
 * 待回收的 region，这个数字会长期接近上限，把「有大量可回收垃圾」误判成「内存不足」。
 * 旧的 {@code shouldDegradeForMemory()} 正是用它做判据，导致本可正常完成的扫描被跳过（漏报）。
 *
 * <p>本探针改用 {@link MemoryPoolMXBean#getCollectionUsage()}——即<b>最近一次 GC 结束后</b>
 * 该内存池的占用，反映的是真实存活集，不含垃圾。只统计老年代（tenured/old）池，
 * 新生代波动大且几乎全是短命对象，不能代表压力。
 *
 * <p><b>用途限定</b>：本探针只用于<b>调节批大小 / 队列深度</b>等「做慢一点」的决策，
 * <b>严禁</b>用它决定「跳过文件」——那是把内存问题转嫁成漏报（方案 §0.5）。
 */
public final class MemoryPressureProbe {

    /** 探针无法取得有效读数时返回该值，调用方应按「无压力」处理。 */
    public static final double UNKNOWN = -1.0D;

    private MemoryPressureProbe() {
    }

    /**
     * 返回老年代 GC 后存活占用与其上限的比值。
     *
     * @return {@code [0,1]} 的比值；无法探测时返回 {@link #UNKNOWN}
     */
    public static double oldGenLiveRatio() {
        long used = 0L;
        long max = 0L;
        boolean found = false;

        List<MemoryPoolMXBean> pools;
        try {
            pools = ManagementFactory.getMemoryPoolMXBeans();
        } catch (RuntimeException e) {
            return UNKNOWN;
        }
        if (pools == null) {
            return UNKNOWN;
        }

        for (MemoryPoolMXBean pool : pools) {
            if (pool == null || !isTenuredPool(pool)) {
                continue;
            }
            // getCollectionUsage() = 最近一次 GC 后的占用（存活集），可能为 null
            MemoryUsage usage = pool.getCollectionUsage();
            if (usage == null) {
                continue;
            }
            long poolMax = usage.getMax();
            if (poolMax <= 0L) {
                // 未设上限的池无法参与比值计算
                continue;
            }
            used += usage.getUsed();
            max += poolMax;
            found = true;
        }

        if (!found || max <= 0L) {
            return UNKNOWN;
        }
        double ratio = (double) used / (double) max;
        if (ratio < 0.0D) {
            return 0.0D;
        }
        return ratio > 1.0D ? 1.0D : ratio;
    }

    /**
     * 判断当前是否达到给定压力阈值。
     *
     * @param threshold {@code (0,1]} 的阈值
     * @return 探针不可用或阈值非法时返回 {@code false}（按无压力处理，绝不因探测失败而降级功能）
     */
    public static boolean isUnderPressure(double threshold) {
        if (Double.isNaN(threshold) || Double.isInfinite(threshold)
                || threshold <= 0.0D || threshold > 1.0D) {
            return false;
        }
        double ratio = oldGenLiveRatio();
        if (ratio == UNKNOWN) {
            return false;
        }
        return ratio >= threshold;
    }

    /** 老年代池名在各 GC 实现下的差异：G1 Old Gen / PS Old Gen / Tenured Gen / CMS Old Gen 等。 */
    private static boolean isTenuredPool(MemoryPoolMXBean pool) {
        if (pool.getType() != java.lang.management.MemoryType.HEAP) {
            return false;
        }
        String name = pool.getName();
        if (name == null) {
            return false;
        }
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("old") || lower.contains("tenured");
    }
}
