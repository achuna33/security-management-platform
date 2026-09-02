package com.codeaudit.code_audit_backend.analysis.quality;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Evaluates canonical default-engine verdicts against a versioned fixture corpus.
 * Missing case keys are intentionally reported as uncovered instead of false negatives.
 */
public final class DefaultEngineQualityBaselineRunner {

    private DefaultEngineQualityBaselineRunner() {
    }

    public static DefaultEngineQualityBaselineReport evaluate(
            String baselineVersion,
            String engineVersion,
            List<DefaultEngineQualityBaselineCase> cases,
            Map<String, FindingVerdict> observedVerdicts,
            long elapsedMs,
            double minimumPrecision,
            double minimumRecall) {
        return evaluate(baselineVersion, engineVersion, cases, observedVerdicts,
                Collections.<String, Long>emptyMap(), elapsedMs, minimumPrecision, minimumRecall);
    }

    public static DefaultEngineQualityBaselineReport evaluate(
            String baselineVersion,
            String engineVersion,
            List<DefaultEngineQualityBaselineCase> cases,
            Map<String, FindingVerdict> observedVerdicts,
            Map<String, Long> caseElapsedMs,
            long elapsedMs,
            double minimumPrecision,
            double minimumRecall) {
        List<DefaultEngineQualityBaselineCase> normalizedCases = normalizeCases(cases);
        Map<String, FindingVerdict> observations = observedVerdicts == null
                ? Collections.<String, FindingVerdict>emptyMap() : observedVerdicts;
        Map<String, Long> timings = caseElapsedMs == null
                ? Collections.<String, Long>emptyMap() : caseElapsedMs;
        Map<String, MutableMetrics> byRule = new TreeMap<String, MutableMetrics>();
        List<String> uncovered = new ArrayList<String>();
        List<String> regressions = new ArrayList<String>();

        for (DefaultEngineQualityBaselineCase baselineCase : normalizedCases) {
            MutableMetrics metrics = byRule.computeIfAbsent(
                    baselineCase.getRuleCode(), MutableMetrics::new);
            metrics.caseCount++;
            FindingVerdict observed = observations.get(baselineCase.getCaseId());
            if (!observations.containsKey(baselineCase.getCaseId())) {
                metrics.uncoveredCaseCount++;
                uncovered.add(baselineCase.getCaseId());
                continue;
            }
            metrics.analyzedCaseCount++;
            Long caseElapsed = timings.get(baselineCase.getCaseId());
            metrics.elapsedMs += caseElapsed != null ? Math.max(0L, caseElapsed.longValue()) : 0L;
            boolean predictedProven = observed == FindingVerdict.PROVEN;
            if (baselineCase.isExpectedVulnerable()) {
                if (predictedProven) {
                    metrics.truePositive++;
                } else {
                    metrics.falseNegative++;
                    regressions.add(baselineCase.getCaseId());
                }
            } else if (predictedProven) {
                metrics.falsePositive++;
                regressions.add(baselineCase.getCaseId());
            } else {
                metrics.trueNegative++;
            }
        }

        Map<String, DefaultEngineQualityBaselineReport.RuleMetrics> reportMetrics =
                new LinkedHashMap<String, DefaultEngineQualityBaselineReport.RuleMetrics>();
        boolean thresholdsPass = true;
        for (Map.Entry<String, MutableMetrics> entry : byRule.entrySet()) {
            MutableMetrics metrics = entry.getValue();
            double precision = ratio(metrics.truePositive,
                    metrics.truePositive + metrics.falsePositive);
            double recall = ratio(metrics.truePositive,
                    metrics.truePositive + metrics.falseNegative);
            reportMetrics.put(entry.getKey(), metrics.freeze(precision, recall));
            if (metrics.analyzedCaseCount == 0
                    || precision < minimumPrecision
                    || recall < minimumRecall) {
                thresholdsPass = false;
            }
        }
        boolean passed = thresholdsPass && uncovered.isEmpty();
        return new DefaultEngineQualityBaselineReport(
                baselineVersion,
                engineVersion,
                elapsedMs,
                minimumPrecision,
                minimumRecall,
                reportMetrics,
                uncovered,
                regressions,
                passed);
    }

    /** Compares rule metrics without treating newly uncovered cases as false negatives. */
    public static Map<String, MetricDelta> compare(
            DefaultEngineQualityBaselineReport current,
            DefaultEngineQualityBaselineReport previous) {
        if (current == null || previous == null) {
            return Collections.emptyMap();
        }
        Set<String> ruleCodes = new LinkedHashSet<String>();
        ruleCodes.addAll(current.getRules().keySet());
        ruleCodes.addAll(previous.getRules().keySet());
        Map<String, MetricDelta> deltas = new LinkedHashMap<String, MetricDelta>();
        for (String ruleCode : ruleCodes) {
            DefaultEngineQualityBaselineReport.RuleMetrics now = current.getRules().get(ruleCode);
            DefaultEngineQualityBaselineReport.RuleMetrics before = previous.getRules().get(ruleCode);
            deltas.put(ruleCode, new MetricDelta(
                    now != null ? now.getPrecision() : 0.0d,
                    before != null ? before.getPrecision() : 0.0d,
                    now != null ? now.getRecall() : 0.0d,
                    before != null ? before.getRecall() : 0.0d,
                    now != null ? now.getElapsedMs() : 0L,
                    before != null ? before.getElapsedMs() : 0L));
        }
        return deltas;
    }

    public static Map<String, MetricDelta> compare(
            DefaultEngineQualityBaselineReport current,
            DefaultEngineQualityBaselineReference reference) {
        if (current == null || reference == null) {
            return Collections.emptyMap();
        }
        Set<String> ruleCodes = new LinkedHashSet<String>();
        ruleCodes.addAll(current.getRules().keySet());
        if (reference.getRules() != null) {
            ruleCodes.addAll(reference.getRules().keySet());
        }
        Map<String, MetricDelta> deltas = new LinkedHashMap<String, MetricDelta>();
        for (String ruleCode : ruleCodes) {
            DefaultEngineQualityBaselineReport.RuleMetrics now = current.getRules().get(ruleCode);
            DefaultEngineQualityBaselineReference.RuleReference before = reference.getRules() != null
                    ? reference.getRules().get(ruleCode) : null;
            deltas.put(ruleCode, new MetricDelta(
                    now != null ? now.getPrecision() : 0.0d,
                    before != null ? before.getPrecision() : 0.0d,
                    now != null ? now.getRecall() : 0.0d,
                    before != null ? before.getRecall() : 0.0d,
                    now != null ? now.getElapsedMs() : 0L,
                    before != null ? before.getElapsedMs() : 0L));
        }
        return deltas;
    }

    public static final class MetricDelta {
        private final double precisionDelta;
        private final double recallDelta;
        private final long elapsedMsDelta;

        MetricDelta(double currentPrecision,
                    double previousPrecision,
                    double currentRecall,
                    double previousRecall,
                    long currentElapsedMs,
                    long previousElapsedMs) {
            this.precisionDelta = currentPrecision - previousPrecision;
            this.recallDelta = currentRecall - previousRecall;
            this.elapsedMsDelta = currentElapsedMs - previousElapsedMs;
        }

        public double getPrecisionDelta() {
            return precisionDelta;
        }

        public double getRecallDelta() {
            return recallDelta;
        }

        public long getElapsedMsDelta() {
            return elapsedMsDelta;
        }
    }

    private static List<DefaultEngineQualityBaselineCase> normalizeCases(
            List<DefaultEngineQualityBaselineCase> cases) {
        if (cases == null || cases.isEmpty()) {
            return Collections.emptyList();
        }
        List<DefaultEngineQualityBaselineCase> normalized =
                new ArrayList<DefaultEngineQualityBaselineCase>(cases);
        normalized.sort(Comparator.comparing(DefaultEngineQualityBaselineCase::getCaseId));
        Set<String> ids = new LinkedHashSet<String>();
        for (DefaultEngineQualityBaselineCase baselineCase : normalized) {
            if (baselineCase == null || blank(baselineCase.getCaseId()) || blank(baselineCase.getRuleCode())) {
                throw new IllegalArgumentException("质量基线 caseId/ruleCode 不能为空");
            }
            if (!ids.add(baselineCase.getCaseId())) {
                throw new IllegalArgumentException("质量基线 caseId 重复: " + baselineCase.getCaseId());
            }
        }
        return normalized;
    }

    private static double ratio(int numerator, int denominator) {
        return denominator == 0 ? 0.0d : (double) numerator / (double) denominator;
    }

    private static boolean blank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static final class MutableMetrics {
        private final String ruleCode;
        private int caseCount;
        private int analyzedCaseCount;
        private int uncoveredCaseCount;
        private int truePositive;
        private int falsePositive;
        private int falseNegative;
        private int trueNegative;
        private long elapsedMs;

        private MutableMetrics(String ruleCode) {
            this.ruleCode = ruleCode;
        }

        private DefaultEngineQualityBaselineReport.RuleMetrics freeze(double precision, double recall) {
            return new DefaultEngineQualityBaselineReport.RuleMetrics(
                    ruleCode,
                    caseCount,
                    analyzedCaseCount,
                    uncoveredCaseCount,
                    truePositive,
                    falsePositive,
                    falseNegative,
                    trueNegative,
                    precision,
                    recall,
                    elapsedMs);
        }
    }
}
