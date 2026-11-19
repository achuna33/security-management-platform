package com.codeaudit.code_audit_backend.analysis.benchmark;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class BenchmarkMetricsTest {

    @Test
    void mixedTruthHasSeparateRecallPrecisionAndCaseFalsePositiveRate() {
        BenchmarkMetrics.ModeRun run = new BenchmarkMetrics.ModeRun();
        run.getSeedResults().add(sample("positive-hit", true, true, true, "COMPLETED"));
        run.getSeedResults().add(sample("positive-miss", true, false, false, "SKIPPED"));
        run.getSeedResults().add(sample("safe-alert", false, true, false, "COMPLETED"));
        run.getSeedResults().add(sample("safe-clean", false, false, false, "COMPLETED"));
        run.getSeedResults().add(sample("safe-open", false, false, false, "REVIEW"));
        run.setTotalFindings(3);
        run.setFalsePositives(2);
        run.setTruePositiveFindings(1);
        BenchmarkMetrics.Summary summary = BenchmarkMetrics.summarize(run);
        assertEquals(2, summary.getMetricsVersion());
        assertEquals(1, summary.getTruePositiveCases());
        assertEquals(1, summary.getFalseNegativeCases());
        assertEquals(1, summary.getFalsePositiveCases());
        assertEquals(1, summary.getTrueNegativeCases());
        assertEquals(1, summary.getUnresolvedSafeCases());
        assertEquals(0.5, summary.getOverallRecall(), 1e-9);
        assertEquals(0.5, summary.getFalsePositiveRate(), 1e-9);
        assertEquals(1.0 / 3, summary.getPrecision(), 1e-9);
        assertEquals(1.0 / 3, summary.getSafeSampleAlertRate(), 1e-9);
        assertEquals(2.0 / 3, summary.getSafeSampleAdjudicationRate(), 1e-9);
    }

    @Test
    void wrongFindingDoesNotCountAsMatchingTruthAndLabelsAreNeverInferred() {
        BenchmarkMetrics.ModeRun run = new BenchmarkMetrics.ModeRun();
        run.getSeedResults().add(sample("wrong-root", true, true, false, "COMPLETED"));
        run.getSeedResults().add(sample("missing-label", null, true, true, "COMPLETED"));
        BenchmarkMetrics.Summary summary = BenchmarkMetrics.summarize(run);
        assertEquals(0.0, summary.getOverallRecall(), 1e-9);
        assertEquals(1, summary.getFalseNegativeCases());
        assertEquals(1, summary.getUnlabeledCases());
        assertNull(summary.getFalsePositiveRate());
        assertNull(summary.getPrecision());
        assertNull(BenchmarkMetrics.summarize(null).getOverallRecall());
    }

    @Test
    void omittedExecutionAndFindingAdjudicationAreNotInferredAsSuccess() {
        BenchmarkMetrics.ModeRun run = new BenchmarkMetrics.ModeRun();
        BenchmarkMetrics.SeedResult safe = new BenchmarkMetrics.SeedResult();
        safe.setVulnerable(false);
        run.getSeedResults().add(safe);
        run.setTotalFindings(2);
        run.setFalsePositives(1);
        BenchmarkMetrics.Summary summary = BenchmarkMetrics.summarize(run);
        assertEquals(1, summary.getUnresolvedSafeCases());
        assertEquals(0, summary.getTrueNegativeCases());
        assertNull(summary.getFalsePositiveRate());
        assertNull(summary.getPrecision());
    }

    private BenchmarkMetrics.SeedResult sample(String id, Boolean vulnerable, boolean found,
                                               boolean matched, String disposition) {
        BenchmarkMetrics.SeedResult sample = new BenchmarkMetrics.SeedResult();
        sample.setSeedId(id);
        sample.setVulnerable(vulnerable);
        sample.setFound(found);
        sample.setTruePositive(matched);
        sample.setDisposition(disposition);
        return sample;
    }
}
