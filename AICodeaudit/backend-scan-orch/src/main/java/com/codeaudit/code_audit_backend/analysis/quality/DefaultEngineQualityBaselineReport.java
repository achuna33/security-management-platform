package com.codeaudit.code_audit_backend.analysis.quality;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Immutable, serializable quality result for one default-engine baseline run. */
public final class DefaultEngineQualityBaselineReport {

    private final String baselineVersion;
    private final String engineVersion;
    private final String runnerKind;
    private final List<String> stagesExecuted;
    private final boolean productionEquivalent;
    private final long elapsedMs;
    private final double minimumPrecision;
    private final double minimumRecall;
    private final Map<String, RuleMetrics> rules;
    private final List<String> uncoveredCaseIds;
    private final List<String> regressions;
    private final String relativeToVersion;
    private final Map<String, DefaultEngineQualityBaselineRunner.MetricDelta> relativeRuleDeltas;
    private final boolean passed;

    DefaultEngineQualityBaselineReport(String baselineVersion,
                                       String engineVersion,
                                       long elapsedMs,
                                       double minimumPrecision,
                                       double minimumRecall,
                                       Map<String, RuleMetrics> rules,
                                       List<String> uncoveredCaseIds,
                                       List<String> regressions,
                                       boolean passed) {
        this(baselineVersion, engineVersion, elapsedMs, minimumPrecision, minimumRecall,
                rules, uncoveredCaseIds, regressions, null,
                Collections.<String, DefaultEngineQualityBaselineRunner.MetricDelta>emptyMap(), passed);
    }

    DefaultEngineQualityBaselineReport(String baselineVersion,
                                       String engineVersion,
                                       long elapsedMs,
                                       double minimumPrecision,
                                       double minimumRecall,
                                       Map<String, RuleMetrics> rules,
                                       List<String> uncoveredCaseIds,
                                       List<String> regressions,
                                       String relativeToVersion,
                                       Map<String, DefaultEngineQualityBaselineRunner.MetricDelta> relativeRuleDeltas,
                                       boolean passed) {
        this.baselineVersion = baselineVersion;
        this.engineVersion = engineVersion;
        this.runnerKind = "lightweight-detector";
        List<String> stages = new ArrayList<String>();
        stages.add("fixture-text-read");
        stages.add("SimpleAuditEngine.auditArtifactSecurityRules");
        this.stagesExecuted = Collections.unmodifiableList(stages);
        this.productionEquivalent = false;
        this.elapsedMs = elapsedMs;
        this.minimumPrecision = minimumPrecision;
        this.minimumRecall = minimumRecall;
        this.rules = Collections.unmodifiableMap(new LinkedHashMap<String, RuleMetrics>(rules));
        this.uncoveredCaseIds = Collections.unmodifiableList(new ArrayList<String>(uncoveredCaseIds));
        this.regressions = Collections.unmodifiableList(new ArrayList<String>(regressions));
        this.relativeToVersion = relativeToVersion;
        this.relativeRuleDeltas = Collections.unmodifiableMap(
                new LinkedHashMap<String, DefaultEngineQualityBaselineRunner.MetricDelta>(relativeRuleDeltas));
        this.passed = passed;
    }

    public String getBaselineVersion() {
        return baselineVersion;
    }

    public String getEngineVersion() {
        return engineVersion;
    }

    public String getRunnerKind() {
        return runnerKind;
    }

    public List<String> getStagesExecuted() {
        return stagesExecuted;
    }

    public boolean isProductionEquivalent() {
        return productionEquivalent;
    }

    public long getElapsedMs() {
        return elapsedMs;
    }

    public double getMinimumPrecision() {
        return minimumPrecision;
    }

    public double getMinimumRecall() {
        return minimumRecall;
    }

    public Map<String, RuleMetrics> getRules() {
        return rules;
    }

    public List<String> getUncoveredCaseIds() {
        return uncoveredCaseIds;
    }

    public List<String> getRegressions() {
        return regressions;
    }

    public String getRelativeToVersion() {
        return relativeToVersion;
    }

    public Map<String, DefaultEngineQualityBaselineRunner.MetricDelta> getRelativeRuleDeltas() {
        return relativeRuleDeltas;
    }

    public boolean isPassed() {
        return passed;
    }

    public DefaultEngineQualityBaselineReport withComparison(
            String referenceVersion,
            Map<String, DefaultEngineQualityBaselineRunner.MetricDelta> deltas) {
        return new DefaultEngineQualityBaselineReport(
                baselineVersion, engineVersion, elapsedMs, minimumPrecision, minimumRecall,
                rules, uncoveredCaseIds, regressions, referenceVersion,
                deltas != null
                        ? deltas
                        : Collections.<String, DefaultEngineQualityBaselineRunner.MetricDelta>emptyMap(),
                passed);
    }

    public int getTotalCaseCount() {
        int total = 0;
        for (RuleMetrics metrics : rules.values()) {
            total += metrics.getCaseCount();
        }
        return total;
    }

    public int getAnalyzedCaseCount() {
        int total = 0;
        for (RuleMetrics metrics : rules.values()) {
            total += metrics.getAnalyzedCaseCount();
        }
        return total;
    }

    public int getUncoveredCaseCount() {
        return uncoveredCaseIds.size();
    }

    /** Per-rule confusion matrix and derived quality metrics. */
    public static final class RuleMetrics {
        private final String ruleCode;
        private final int caseCount;
        private final int analyzedCaseCount;
        private final int uncoveredCaseCount;
        private final int truePositive;
        private final int falsePositive;
        private final int falseNegative;
        private final int trueNegative;
        private final double precision;
        private final double recall;
        private final long elapsedMs;

        RuleMetrics(String ruleCode,
                    int caseCount,
                    int analyzedCaseCount,
                    int uncoveredCaseCount,
                    int truePositive,
                    int falsePositive,
                    int falseNegative,
                    int trueNegative,
                    double precision,
                    double recall,
                    long elapsedMs) {
            this.ruleCode = ruleCode;
            this.caseCount = caseCount;
            this.analyzedCaseCount = analyzedCaseCount;
            this.uncoveredCaseCount = uncoveredCaseCount;
            this.truePositive = truePositive;
            this.falsePositive = falsePositive;
            this.falseNegative = falseNegative;
            this.trueNegative = trueNegative;
            this.precision = precision;
            this.recall = recall;
            this.elapsedMs = elapsedMs;
        }

        public String getRuleCode() {
            return ruleCode;
        }

        public int getCaseCount() {
            return caseCount;
        }

        public int getAnalyzedCaseCount() {
            return analyzedCaseCount;
        }

        public int getUncoveredCaseCount() {
            return uncoveredCaseCount;
        }

        public int getTruePositive() {
            return truePositive;
        }

        public int getFalsePositive() {
            return falsePositive;
        }

        public int getFalseNegative() {
            return falseNegative;
        }

        public int getTrueNegative() {
            return trueNegative;
        }

        public double getPrecision() {
            return precision;
        }

        public double getRecall() {
            return recall;
        }

        public long getElapsedMs() {
            return elapsedMs;
        }
    }
}
