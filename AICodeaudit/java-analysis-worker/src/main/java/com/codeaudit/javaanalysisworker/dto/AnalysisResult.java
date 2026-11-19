package com.codeaudit.javaanalysisworker.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;
import java.util.Map;

@JsonInclude(JsonInclude.Include.NON_NULL)
public class AnalysisResult {

    private String analysisRunId;
    private AnalysisState state;
    private String completeness; // backend 契约字段，worker 仅容忍
    private String engine;
    private String analyzerVersion;
    private String analysisLevel; // backend 契约字段，worker 仅容忍
    private String modelPackVersion;
    private String profile;
    private String requestedEngine;
    private String effectiveEngine;
    private String degradedReason;
    private List<Object> findings;
    private AnalysisMetrics metrics;
    private Map<String, Object> artifacts;
    private Map<String, Object> callGraph;
    private Map<String, Object> businessRelationFacts;
    private List<Object> warnings;
    private Map<Long, List<Map<String, Object>>> legacyRuleResults;

    public static Builder builder() {
        return new Builder();
    }

    public String getAnalysisRunId() {
        return analysisRunId;
    }

    public AnalysisState getState() {
        return state;
    }

    public String getCompleteness() {
        return completeness;
    }

    public void setCompleteness(String completeness) {
        this.completeness = completeness;
    }

    public String getAnalysisLevel() {
        return analysisLevel;
    }

    public void setAnalysisLevel(String analysisLevel) {
        this.analysisLevel = analysisLevel;
    }

    public Map<String, Object> getCallGraph() {
        return callGraph;
    }

    public void setCallGraph(Map<String, Object> callGraph) {
        this.callGraph = callGraph;
    }

    public Map<String, Object> getBusinessRelationFacts() {
        return businessRelationFacts;
    }

    public void setBusinessRelationFacts(Map<String, Object> businessRelationFacts) {
        this.businessRelationFacts = businessRelationFacts;
    }

    public String getEngine() {
        return engine;
    }

    public String getAnalyzerVersion() {
        return analyzerVersion;
    }

    public String getModelPackVersion() {
        return modelPackVersion;
    }

    public String getProfile() {
        return profile;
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

    public List<Object> getFindings() {
        return findings;
    }

    public AnalysisMetrics getMetrics() {
        return metrics;
    }

    public Map<String, Object> getArtifacts() {
        return artifacts;
    }

    public List<Object> getWarnings() {
        return warnings;
    }

    public Map<Long, List<Map<String, Object>>> getLegacyRuleResults() {
        return legacyRuleResults;
    }

    public static final class Builder {
        private final AnalysisResult value = new AnalysisResult();

        public Builder analysisRunId(String analysisRunId) {
            value.analysisRunId = analysisRunId;
            return this;
        }

        public Builder state(AnalysisState state) {
            value.state = state;
            return this;
        }

        public Builder engine(String engine) {
            value.engine = engine;
            return this;
        }

        public Builder analyzerVersion(String analyzerVersion) {
            value.analyzerVersion = analyzerVersion;
            return this;
        }

        public Builder modelPackVersion(String modelPackVersion) {
            value.modelPackVersion = modelPackVersion;
            return this;
        }

        public Builder profile(String profile) {
            value.profile = profile;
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

        public Builder findings(List<Object> findings) {
            value.findings = findings;
            return this;
        }

        public Builder metrics(AnalysisMetrics metrics) {
            value.metrics = metrics;
            return this;
        }

        public Builder artifacts(Map<String, Object> artifacts) {
            value.artifacts = artifacts;
            return this;
        }

        public Builder callGraph(Map<String, Object> callGraph) {
            value.callGraph = callGraph;
            return this;
        }

        public Builder businessRelationFacts(Map<String, Object> facts) {
            value.businessRelationFacts = facts;
            return this;
        }

        public Builder warnings(List<Object> warnings) {
            value.warnings = warnings;
            return this;
        }

        public Builder legacyRuleResults(Map<Long, List<Map<String, Object>>> legacyRuleResults) {
            value.legacyRuleResults = legacyRuleResults;
            return this;
        }

        public AnalysisResult build() {
            return value;
        }
    }

    public void setAnalysisRunId(String analysisRunId) {
        this.analysisRunId = analysisRunId;
    }

    public void setState(AnalysisState state) {
        this.state = state;
    }

    public void setEngine(String engine) {
        this.engine = engine;
    }

    public void setProfile(String profile) {
        this.profile = profile;
    }

    public void setLegacyRuleResults(Map<Long, List<Map<String, Object>>> legacyRuleResults) {
        this.legacyRuleResults = legacyRuleResults;
    }
}
