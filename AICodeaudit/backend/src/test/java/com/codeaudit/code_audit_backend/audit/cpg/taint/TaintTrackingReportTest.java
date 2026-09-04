package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class TaintTrackingReportTest {

    @Test
    void resourceFailureOutranksAConfirmedBreakForTheSameFinding() {
        ReportMaps maps = new ReportMaps();

        maps.record(FindingVerdict.INCONCLUSIVE, "missing class source");
        maps.record(FindingVerdict.NOT_REACHABLE, "taint break");

        TaintTrackingReport report = maps.report();
        assertEquals(FindingVerdict.INCONCLUSIVE, report.lookupVerdict(11L, ReportMaps.KEY));
        assertEquals("missing class source", report.lookupReason(11L, ReportMaps.KEY));
        assertNull(TaintFindingKeys.lookup(report.getLegacyVerdicts(), 11L, ReportMaps.KEY));
    }

    @Test
    void provenPathClearsEarlierDegradationForTheSameFinding() {
        ReportMaps maps = new ReportMaps();

        maps.record(FindingVerdict.INCONCLUSIVE, "missing class source");
        maps.record(FindingVerdict.PROVEN, null);

        TaintTrackingReport report = maps.report();
        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, ReportMaps.KEY));
        assertNull(report.lookupReason(11L, ReportMaps.KEY));
        assertEquals(Boolean.TRUE,
                TaintFindingKeys.lookup(report.getLegacyVerdicts(), 11L, ReportMaps.KEY));
    }

    @Test
    void candidatePathCannotBeHiddenByNotReachablePath() {
        ReportMaps maps = new ReportMaps();

        maps.record(FindingVerdict.NOT_REACHABLE, "one path stopped");
        maps.record(FindingVerdict.CANDIDATE, "ASSUMED_SOURCE_ALL_PARAMS");

        TaintTrackingReport report = maps.report();
        assertEquals(FindingVerdict.CANDIDATE, report.lookupVerdict(11L, ReportMaps.KEY));
        assertEquals("ASSUMED_SOURCE_ALL_PARAMS", report.lookupReason(11L, ReportMaps.KEY));
        assertNull(TaintFindingKeys.lookup(report.getLegacyVerdicts(), 11L, ReportMaps.KEY));
    }

    @Test
    void fileKeyLookupFallsBackToEngineClassNameKey() {
        ReportMaps maps = new ReportMaps();
        maps.record(FindingVerdict.NOT_REACHABLE, "链路在第二跳中断");

        TaintTrackingReport report = maps.report();
        // 落库侧候选键：file 路径键在前，引擎记录的 类名:方法:行号 键兜底
        List<String> candidateKeys = Arrays.<String>asList(
                "src/main/java/app/Controller.java:run:12", ReportMaps.KEY);

        assertEquals(FindingVerdict.NOT_REACHABLE, report.lookupVerdict(11L, candidateKeys));
        assertEquals("链路在第二跳中断", report.lookupReason(11L, candidateKeys));
    }

    @Test
    void confidenceLookupFallsBackToEngineClassNameKey() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new HashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // 2 条链：1 条贯通完成（进度 1）、1 条中断但传播了 1/3 跳（部分传播计分），Web 入口
        // 证据层口径：50 + 50×((1 + 1/3) / 2) ≈ 83%
        ChainTrace completed = new ChainTrace(11L, ReportMaps.KEY, 2);
        completed.markHopPropagated();
        completed.markHopPropagated();
        completed.setFullyPropagated(true);
        ChainTrace broken = new ChainTrace(11L, ReportMaps.KEY, 3);
        broken.markHopPropagated();
        broken.markBroken(1);
        TaintTrackingReport.recordTrace(summaries, completed);
        TaintTrackingReport.recordTrace(summaries, broken);
        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<String, FindingVerdict>(),
                new HashMap<String, String>(), summaries, null);

        List<String> candidateKeys = Arrays.<String>asList(
                "src/main/java/app/Controller.java:run:12", ReportMaps.KEY);

        assertEquals(Double.valueOf(0.83d), report.lookupConfidence(11L, candidateKeys));
        assertNull(report.lookupConfidence(11L, Collections.<String>singletonList(
                "src/main/java/app/Controller.java:run:12")));
    }

    private static final class ReportMaps {
        private static final String KEY = "app.Controller:run:12";

        private final Map<String, Boolean> legacy = new HashMap<String, Boolean>();
        private final Map<String, FindingVerdict> verdicts = new HashMap<String, FindingVerdict>();
        private final Map<String, String> reasons = new HashMap<String, String>();

        private void record(FindingVerdict verdict, String reason) {
            TaintTrackingReport.record(legacy, verdicts, reasons, 11L, KEY, verdict, reason);
        }

        private TaintTrackingReport report() {
            return new TaintTrackingReport(legacy, verdicts, reasons, null);
        }
    }
}
