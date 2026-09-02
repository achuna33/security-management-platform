package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link MemoryPressureProbe} 契约测试（方案 §3.2）。
 *
 * <p>探针依赖运行时 GC 状态，无法断言具体数值；这里锁定的是<b>行为契约</b>：
 * 读数落在合法区间、非法阈值与探测失败一律按「无压力」处理
 * （绝不能因为探测不确定就降级扫描功能）。
 */
class MemoryPressureProbeTest {

    @Test
    void oldGenLiveRatio_isEitherUnknownOrWithinUnitInterval() {
        double ratio = MemoryPressureProbe.oldGenLiveRatio();
        boolean valid = ratio == MemoryPressureProbe.UNKNOWN
                || (ratio >= 0.0D && ratio <= 1.0D);
        assertTrue(valid, "读数必须是 UNKNOWN 或落在 [0,1]，实际=" + ratio);
    }

    @Test
    void isUnderPressure_rejectsInvalidThresholdsAsNoPressure() {
        assertFalse(MemoryPressureProbe.isUnderPressure(0.0D), "阈值 0 非法");
        assertFalse(MemoryPressureProbe.isUnderPressure(-0.5D), "负阈值非法");
        assertFalse(MemoryPressureProbe.isUnderPressure(1.5D), "阈值 >1 非法");
        assertFalse(MemoryPressureProbe.isUnderPressure(Double.NaN), "NaN 非法");
        assertFalse(MemoryPressureProbe.isUnderPressure(Double.POSITIVE_INFINITY), "Inf 非法");
    }

    @Test
    void isUnderPressure_atFullThresholdIsEffectivelyNeverTrue() {
        // 阈值 1.0 表示「老年代存活集已占满上限」，正常测试环境不可能成立
        assertFalse(MemoryPressureProbe.isUnderPressure(1.0D),
                "正常运行下不应判定为满载压力");
    }

    @Test
    void isUnderPressure_atMinimalThresholdMatchesProbeAvailability() {
        double ratio = MemoryPressureProbe.oldGenLiveRatio();
        boolean underMinimal = MemoryPressureProbe.isUnderPressure(Double.MIN_VALUE);
        if (ratio == MemoryPressureProbe.UNKNOWN) {
            assertFalse(underMinimal, "探针不可用时必须按无压力处理");
        } else {
            // 有读数时，极小阈值应当被触发（ratio >= MIN_VALUE），除非存活集恰为 0
            assertTrue(underMinimal || ratio == 0.0D,
                    "有读数且非零时，极小阈值应判定为有压力；ratio=" + ratio);
        }
    }
}
