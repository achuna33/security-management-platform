package com.codeaudit.code_audit_backend.analysis.quality;

import java.util.LinkedHashMap;
import java.util.Map;

/** Checked-in reference metrics used for relative quality reporting. */
public class DefaultEngineQualityBaselineReference {

    private String baselineVersion;
    private Map<String, RuleReference> rules = new LinkedHashMap<String, RuleReference>();

    public DefaultEngineQualityBaselineReference() {
    }

    public String getBaselineVersion() {
        return baselineVersion;
    }

    public void setBaselineVersion(String baselineVersion) {
        this.baselineVersion = baselineVersion;
    }

    public Map<String, RuleReference> getRules() {
        return rules;
    }

    public void setRules(Map<String, RuleReference> rules) {
        this.rules = rules;
    }

    public static class RuleReference {
        private double precision;
        private double recall;
        private long elapsedMs;

        public RuleReference() {
        }

        public double getPrecision() {
            return precision;
        }

        public void setPrecision(double precision) {
            this.precision = precision;
        }

        public double getRecall() {
            return recall;
        }

        public void setRecall(double recall) {
            this.recall = recall;
        }

        public long getElapsedMs() {
            return elapsedMs;
        }

        public void setElapsedMs(long elapsedMs) {
            this.elapsedMs = elapsedMs;
        }
    }
}
