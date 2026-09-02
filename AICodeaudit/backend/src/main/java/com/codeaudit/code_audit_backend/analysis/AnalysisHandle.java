package com.codeaudit.code_audit_backend.analysis;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Value;

@Value
public class AnalysisHandle {
    String analysisRunId;
    String engine;
    AnalysisState state;
    String requestedEngine;
    String effectiveEngine;
    String degradedReason;

    @JsonCreator
    public AnalysisHandle(@JsonProperty("analysisRunId") String analysisRunId,
                          @JsonProperty("engine") String engine,
                          @JsonProperty("state") AnalysisState state,
                          @JsonProperty("requestedEngine") String requestedEngine,
                          @JsonProperty("effectiveEngine") String effectiveEngine,
                          @JsonProperty("degradedReason") String degradedReason) {
        this.analysisRunId = analysisRunId;
        this.engine = engine;
        this.state = state;
        this.requestedEngine = requestedEngine;
        this.effectiveEngine = effectiveEngine;
        this.degradedReason = degradedReason;
    }

    public AnalysisHandle(String analysisRunId, String engine, AnalysisState state) {
        this(analysisRunId, engine, state, engine, engine, null);
    }

    public static AnalysisHandle of(String analysisRunId, String engine, AnalysisState state) {
        return new AnalysisHandle(analysisRunId, engine, state);
    }

    public static AnalysisHandle of(String analysisRunId,
                                    String engine,
                                    AnalysisState state,
                                    String requestedEngine,
                                    String effectiveEngine,
                                    String degradedReason) {
        return new AnalysisHandle(analysisRunId, engine, state, requestedEngine, effectiveEngine, degradedReason);
    }
}
