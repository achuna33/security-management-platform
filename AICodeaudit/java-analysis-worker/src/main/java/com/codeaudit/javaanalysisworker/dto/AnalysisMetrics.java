package com.codeaudit.javaanalysisworker.dto;

import java.util.Map;

public class AnalysisMetrics {

    private long elapsedMs;
    private int ruleGroupCount;
    private int candidateFindingCount;
    private int persistedFindingCount;
    private Map<String, Object> stageMetrics;

    public static Builder builder() {
        return new Builder();
    }

    public long getElapsedMs() {
        return elapsedMs;
    }

    public int getRuleGroupCount() {
        return ruleGroupCount;
    }

    public int getCandidateFindingCount() {
        return candidateFindingCount;
    }

    public int getPersistedFindingCount() {
        return persistedFindingCount;
    }

    public Map<String, Object> getStageMetrics() {
        return stageMetrics;
    }

    public static final class Builder {
        private final AnalysisMetrics value = new AnalysisMetrics();

        public Builder elapsedMs(long elapsedMs) {
            value.elapsedMs = elapsedMs;
            return this;
        }

        public Builder ruleGroupCount(int ruleGroupCount) {
            value.ruleGroupCount = ruleGroupCount;
            return this;
        }

        public Builder candidateFindingCount(int candidateFindingCount) {
            value.candidateFindingCount = candidateFindingCount;
            return this;
        }

        public Builder persistedFindingCount(int persistedFindingCount) {
            value.persistedFindingCount = persistedFindingCount;
            return this;
        }

        public Builder stageMetrics(Map<String, Object> stageMetrics) {
            value.stageMetrics = stageMetrics;
            return this;
        }

        public AnalysisMetrics build() {
            return value;
        }
    }
}
