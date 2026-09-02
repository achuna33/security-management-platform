package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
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
