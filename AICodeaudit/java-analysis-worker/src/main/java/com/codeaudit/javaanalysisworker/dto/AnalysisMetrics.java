package com.codeaudit.javaanalysisworker.dto;

import java.util.Map;

public class AnalysisMetrics {

    private long elapsedMs;
    private int ruleGroupCount;
    private int candidateFindingCount;
    private int persistedFindingCount;
    // 以下为 backend 契约字段（worker-v1 golden fixtures 锁定），worker 仅容忍。
    // M6.3 三值对账（与 backend AnalysisMetrics 同名口径）：证据去重后行数 / verdict 闸门后漏洞行数
    private int evidenceRowPersistedCount;
    private int vulnerabilityRowPersistedCount;
    private int failedFileCount;
    private int failedRuleCount;
    private int timedOutStageCount;
    private int truncatedResultCount;
    private int persistenceFailureCount;
    private Map<String, Object> stageMetrics;

    public int getEvidenceRowPersistedCount() {
        return evidenceRowPersistedCount;
    }

    public void setEvidenceRowPersistedCount(int evidenceRowPersistedCount) {
        this.evidenceRowPersistedCount = evidenceRowPersistedCount;
    }

    public int getVulnerabilityRowPersistedCount() {
        return vulnerabilityRowPersistedCount;
    }

    public void setVulnerabilityRowPersistedCount(int vulnerabilityRowPersistedCount) {
        this.vulnerabilityRowPersistedCount = vulnerabilityRowPersistedCount;
    }

    public int getFailedFileCount() {
        return failedFileCount;
    }

    public void setFailedFileCount(int failedFileCount) {
        this.failedFileCount = failedFileCount;
    }

    public int getFailedRuleCount() {
        return failedRuleCount;
    }

    public void setFailedRuleCount(int failedRuleCount) {
        this.failedRuleCount = failedRuleCount;
    }

    public int getTimedOutStageCount() {
        return timedOutStageCount;
    }

    public void setTimedOutStageCount(int timedOutStageCount) {
        this.timedOutStageCount = timedOutStageCount;
    }

    public int getTruncatedResultCount() {
        return truncatedResultCount;
    }

    public void setTruncatedResultCount(int truncatedResultCount) {
        this.truncatedResultCount = truncatedResultCount;
    }

    public int getPersistenceFailureCount() {
        return persistenceFailureCount;
    }

    public void setPersistenceFailureCount(int persistenceFailureCount) {
        this.persistenceFailureCount = persistenceFailureCount;
    }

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
