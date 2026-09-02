package com.codeaudit.code_audit_backend.analysis.quality;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultEngineQualityBaselineRunnerTest {

    @Test
    void calculatesConfusionMatrixThresholdsAndTimingsPerRule() {
        List<DefaultEngineQualityBaselineCase> cases = Arrays.asList(
                baselineCase("tp", "SQL_INJECTION", true),
                baselineCase("fn", "SQL_INJECTION", true),
                baselineCase("fp", "SQL_INJECTION", false),
                baselineCase("tn", "SQL_INJECTION", false));
        Map<String, FindingVerdict> observed = new HashMap<String, FindingVerdict>();
        observed.put("tp", FindingVerdict.PROVEN);
        observed.put("fn", FindingVerdict.NOT_REACHABLE);
        observed.put("fp", FindingVerdict.PROVEN);
        observed.put("tn", FindingVerdict.SANITIZED);
        Map<String, Long> timings = new HashMap<String, Long>();
        timings.put("tp", 10L);
        timings.put("fn", 20L);
        timings.put("fp", 30L);
        timings.put("tn", 40L);

        DefaultEngineQualityBaselineReport report = DefaultEngineQualityBaselineRunner.evaluate(
                "v1", "engine/1", cases, observed, timings, 100L, 0.80d, 0.80d);
        DefaultEngineQualityBaselineReport.RuleMetrics metrics = report.getRules().get("SQL_INJECTION");

        assertEquals(1, metrics.getTruePositive());
        assertEquals(1, metrics.getFalsePositive());
        assertEquals(1, metrics.getFalseNegative());
        assertEquals(1, metrics.getTrueNegative());
        assertEquals(0.5d, metrics.getPrecision(), 0.0001d);
        assertEquals(0.5d, metrics.getRecall(), 0.0001d);
        assertEquals(100L, metrics.getElapsedMs());
        assertEquals(Arrays.asList("fn", "fp"), report.getRegressions());
        assertFalse(report.isPassed());
    }

    @Test
    void reportsMissingObservationAsUncoveredInsteadOfFalseNegative() {
        DefaultEngineQualityBaselineReport report = DefaultEngineQualityBaselineRunner.evaluate(
                "v1", "engine/1",
                Collections.singletonList(baselineCase("pending", "PATH_TRAVERSAL", true)),
                Collections.<String, FindingVerdict>emptyMap(),
                1L, 0.0d, 0.0d);
        DefaultEngineQualityBaselineReport.RuleMetrics metrics = report.getRules().get("PATH_TRAVERSAL");

        assertEquals(0, metrics.getFalseNegative());
        assertEquals(1, metrics.getUncoveredCaseCount());
        assertEquals(Collections.singletonList("pending"), report.getUncoveredCaseIds());
        assertFalse(report.isPassed());
    }

    @Test
    void comparesPrecisionRecallAndElapsedTimeAgainstPreviousBaseline() {
        DefaultEngineQualityBaselineReport previous = report(1.0d, 0.5d, 10L);
        DefaultEngineQualityBaselineReport current = report(0.5d, 1.0d, 30L);

        DefaultEngineQualityBaselineRunner.MetricDelta delta =
                DefaultEngineQualityBaselineRunner.compare(current, previous).get("SQL_INJECTION");

        assertEquals(-0.5d, delta.getPrecisionDelta(), 0.0001d);
        assertEquals(0.5d, delta.getRecallDelta(), 0.0001d);
        assertEquals(20L, delta.getElapsedMsDelta());
    }

    @Test
    void comparesAgainstCheckedInReferenceContract() {
        DefaultEngineQualityBaselineReport current = report(0.9d, 0.8d, 30L);
        DefaultEngineQualityBaselineReference reference = new DefaultEngineQualityBaselineReference();
        DefaultEngineQualityBaselineReference.RuleReference sql =
                new DefaultEngineQualityBaselineReference.RuleReference();
        sql.setPrecision(0.8d);
        sql.setRecall(0.7d);
        sql.setElapsedMs(20L);
        Map<String, DefaultEngineQualityBaselineReference.RuleReference> rules =
                new HashMap<String, DefaultEngineQualityBaselineReference.RuleReference>();
        rules.put("SQL_INJECTION", sql);
        reference.setRules(rules);

        DefaultEngineQualityBaselineRunner.MetricDelta delta =
                DefaultEngineQualityBaselineRunner.compare(current, reference).get("SQL_INJECTION");

        assertEquals(0.1d, delta.getPrecisionDelta(), 0.0001d);
        assertEquals(0.1d, delta.getRecallDelta(), 0.0001d);
        assertEquals(10L, delta.getElapsedMsDelta());
    }

    @Test
    void rejectsDuplicateCaseIds() {
        List<DefaultEngineQualityBaselineCase> cases = Arrays.asList(
                baselineCase("duplicate", "SQL_INJECTION", true),
                baselineCase("duplicate", "COMMAND_INJECTION", false));

        assertThrows(IllegalArgumentException.class, () -> DefaultEngineQualityBaselineRunner.evaluate(
                "v1", "engine/1", cases, Collections.<String, FindingVerdict>emptyMap(),
                0L, 0.0d, 0.0d));
    }

    private static DefaultEngineQualityBaselineReport report(double precision,
                                                              double recall,
                                                              long elapsedMs) {
        DefaultEngineQualityBaselineReport.RuleMetrics metrics =
                new DefaultEngineQualityBaselineReport.RuleMetrics(
                        "SQL_INJECTION", 1, 1, 0, 1, 0, 0, 0,
                        precision, recall, elapsedMs);
        Map<String, DefaultEngineQualityBaselineReport.RuleMetrics> rules =
                new HashMap<String, DefaultEngineQualityBaselineReport.RuleMetrics>();
        rules.put("SQL_INJECTION", metrics);
        return new DefaultEngineQualityBaselineReport(
                "v1", "engine/1", elapsedMs, 0.0d, 0.0d,
                rules, Collections.<String>emptyList(), Collections.<String>emptyList(), true);
    }

    private static DefaultEngineQualityBaselineCase baselineCase(String id,
                                                                 String ruleCode,
                                                                 boolean vulnerable) {
        return new DefaultEngineQualityBaselineCase(
                id, ruleCode, "unit", "SOURCE", id + ".java", vulnerable);
    }
}
