package com.codeaudit.javaanalysisworker.dto;

import java.util.List;

public class AnalysisStatus {

    private String analysisRunId;
    private String engine;
    private AnalysisState state;
    private String completeness; // backend 契约字段，worker 仅容忍
    private int progressPercent;
    private String stage;
    private String message;
    private AnalysisMetrics metrics; // backend 契约字段，worker 仅容忍
    private List<Object> warnings; // backend 契约字段，worker 仅容忍
    private String requestedEngine;
    private String effectiveEngine;
    private String degradedReason;
    private String submittedAt;
    private String startedAt;
    private String completedAt;
    private int queueDepth;
    private int activeCount;

    public String getCompleteness() {
        return completeness;
    }

    public void setCompleteness(String completeness) {
        this.completeness = completeness;
    }

    public AnalysisMetrics getMetrics() {
        return metrics;
    }

    public void setMetrics(AnalysisMetrics metrics) {
        this.metrics = metrics;
    }

    public List<Object> getWarnings() {
        return warnings;
    }

    public void setWarnings(List<Object> warnings) {
        this.warnings = warnings;
    }

    public static Builder builder() {
        return new Builder();
    }

    public String getAnalysisRunId() {
        return analysisRunId;
    }

    public String getEngine() {
        return engine;
    }

    public AnalysisState getState() {
        return state;
    }

    public int getProgressPercent() {
        return progressPercent;
    }

    public String getStage() {
        return stage;
    }

    public String getMessage() {
        return message;
    }

    public String getRequestedEngine() {
        return requestedEngine;
    }

    public String getEffectiveEngine() {
        return effectiveEngine;
    }

    public String getDegradedReason() {
        return degradedReason;
    }

    public String getSubmittedAt() {
        return submittedAt;
    }

    public String getStartedAt() {
        return startedAt;
    }

    public String getCompletedAt() {
        return completedAt;
    }

    public int getQueueDepth() {
        return queueDepth;
    }

    public int getActiveCount() {
        return activeCount;
    }

    public static final class Builder {
        private final AnalysisStatus value = new AnalysisStatus();

        public Builder analysisRunId(String analysisRunId) {
            value.analysisRunId = analysisRunId;
            return this;
        }

        public Builder engine(String engine) {
            value.engine = engine;
            return this;
        }

        public Builder state(AnalysisState state) {
            value.state = state;
            return this;
        }

        public Builder progressPercent(int progressPercent) {
            value.progressPercent = progressPercent;
            return this;
        }

        public Builder stage(String stage) {
            value.stage = stage;
            return this;
        }

        public Builder message(String message) {
            value.message = message;
            return this;
        }

        public Builder requestedEngine(String requestedEngine) {
            value.requestedEngine = requestedEngine;
            return this;
        }

        public Builder effectiveEngine(String effectiveEngine) {
            value.effectiveEngine = effectiveEngine;
            return this;
        }

        public Builder degradedReason(String degradedReason) {
            value.degradedReason = degradedReason;
            return this;
        }

        public Builder submittedAt(String submittedAt) {
            value.submittedAt = submittedAt;
            return this;
        }

        public Builder startedAt(String startedAt) {
            value.startedAt = startedAt;
            return this;
        }

        public Builder completedAt(String completedAt) {
            value.completedAt = completedAt;
            return this;
        }

        public Builder queueDepth(int queueDepth) {
            value.queueDepth = queueDepth;
            return this;
        }

        public Builder activeCount(int activeCount) {
            value.activeCount = activeCount;
            return this;
        }

        public AnalysisStatus build() {
            return value;
        }
    }
}
