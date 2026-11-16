package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * WorkerPhaseProgressBridge（进度细化 2026-11-16）：渐近估算数学性质 + 节流 + 空直通。
 */
class WorkerPhaseProgressBridgeTest {

    private static final class RecordingReporter implements ScanProgressReporter {
        final List<int[]> percents = new ArrayList<int[]>();
        final List<String> details = new ArrayList<String>();

        @Override
        public void update(int progressPercent, ScanStage stage, String detailMessage) {
            percents.add(new int[] { progressPercent, stage.ordinal() });
            details.add(detailMessage);
        }

        @Override
        public void checkCancelled() {
        }
    }

    @Test
    void percentIsAsymptoticMonotonicAndNeverReachesCap() {
        assertEquals(WorkerPhaseProgressBridge.BASE_PERCENT,
                WorkerPhaseProgressBridge.percentForElapsed(0));
        int prev = WorkerPhaseProgressBridge.BASE_PERCENT;
        // 0 → 3 天全程单调，且永不超过 MAX_REPORT_PERCENT（估算不得抢占真实完成进度 78）
        for (long elapsed = 0; elapsed <= 3L * 24 * 3600 * 1000; elapsed += 60_000L) {
            int percent = WorkerPhaseProgressBridge.percentForElapsed(elapsed);
            assertTrue(percent >= prev, "elapsed=" + elapsed + " percent 回退 " + prev + "->" + percent);
            assertTrue(percent <= WorkerPhaseProgressBridge.MAX_REPORT_PERCENT,
                    "elapsed=" + elapsed + " percent 越过估算上限: " + percent);
            prev = percent;
        }
        assertEquals(WorkerPhaseProgressBridge.MAX_REPORT_PERCENT, prev);
    }

    @Test
    void tickThrottlesUntilIntervalElapsedAndDedupsBursts() {
        RecordingReporter reporter = new RecordingReporter();
        long t0 = System.currentTimeMillis();
        WorkerPhaseProgressBridge bridge = WorkerPhaseProgressBridge.start(reporter, "JAVA_DEEP");
        // 未到 15s 节流窗：吞掉
        bridge.tick("RUNNING", t0 + 5_000);
        bridge.tick("RUNNING", t0 + 14_999);
        assertTrue(reporter.percents.isEmpty(), "节流窗内的 tick 不应落库");
        // 过窗：放行一次，detail 含引擎标签与估算标注
        bridge.tick("RUNNING", t0 + 16_000);
        assertEquals(1, reporter.percents.size());
        assertEquals(ScanStage.SAST_SCAN.ordinal(), reporter.percents.get(0)[1]);
        assertTrue(reporter.details.get(0).contains("JAVA_DEEP"));
        assertTrue(reporter.details.get(0).contains("按耗时估算"));
        // 15s 窗口内的突发：全部抑制
        bridge.tick("RUNNING", t0 + 16_050);
        bridge.tick("RUNNING", t0 + 16_100);
        assertEquals(1, reporter.percents.size());
        // 距上次放行满 15s：再放一次
        bridge.tick("RUNNING", t0 + 31_000);
        assertEquals(2, reporter.percents.size());
        bridge.close();
    }

    @Test
    void tickReportsMonotonicPercentsAcrossWindow() {
        RecordingReporter reporter = new RecordingReporter();
        long t0 = System.currentTimeMillis();
        WorkerPhaseProgressBridge bridge = WorkerPhaseProgressBridge.start(reporter, "GO_DEEP");
        int prev = 0;
        for (long t = 15_000; t <= 45 * 60_000L; t += 60_000L) {
            bridge.tick("RUNNING", t0 + t);
        }
        for (int[] p : reporter.percents) {
            assertTrue(p[0] >= prev, "tick 序列 percent 回退");
            assertTrue(p[0] <= WorkerPhaseProgressBridge.MAX_REPORT_PERCENT);
            prev = p[0];
        }
        assertTrue(prev > WorkerPhaseProgressBridge.BASE_PERCENT, "长窗口后估算应有明显推进: " + prev);
        bridge.close();
    }

    @Test
    void nullReporterIsSilentPassthrough() {
        WorkerPhaseProgressBridge bridge = WorkerPhaseProgressBridge.startWithTicker(null, "PYTHON");
        long t0 = System.currentTimeMillis();
        bridge.tick("RUNNING", t0 + 60_000);
        bridge.close();
        assertNull(null); // 到此无异常即通过：空 reporter 不建线程、不写库
    }

    @Test
    void tickSwallowsReporterFailure() {
        ScanProgressReporter throwing = new ScanProgressReporter() {
            @Override
            public void update(int progressPercent, ScanStage stage, String detailMessage) {
                throw new IllegalStateException("db down");
            }

            @Override
            public void checkCancelled() {
            }
        };
        WorkerPhaseProgressBridge bridge = WorkerPhaseProgressBridge.start(throwing, "NODE");
        long t0 = System.currentTimeMillis();
        bridge.tick("RUNNING", t0 + 60_000); // 不得外抛
        bridge.close();
    }
}
