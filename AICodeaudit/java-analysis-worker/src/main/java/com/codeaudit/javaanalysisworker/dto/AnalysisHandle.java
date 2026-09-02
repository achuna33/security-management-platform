package com.codeaudit.javaanalysisworker.dto;

public class AnalysisHandle {

    private String analysisRunId;
    private String engine;
    private AnalysisState state;
    private String requestedEngine;
    private String effectiveEngine;
    private String degradedReason;

    public static AnalysisHandle of(String analysisRunId, String engine, AnalysisState state) {
        AnalysisHandle handle = new AnalysisHandle();
        handle.analysisRunId = analysisRunId;
        handle.engine = engine;
        handle.state = state;
        handle.requestedEngine = engine;
        handle.effectiveEngine = engine;
        return handle;
    }

    public static AnalysisHandle of(String analysisRunId,
                                    String engine,
                                    AnalysisState state,
                                    String requestedEngine,
                                    String effectiveEngine,
                                    String degradedReason) {
        AnalysisHandle handle = new AnalysisHandle();
        handle.analysisRunId = analysisRunId;
        handle.engine = engine;
        handle.state = state;
        handle.requestedEngine = requestedEngine;
        handle.effectiveEngine = effectiveEngine;
        handle.degradedReason = degradedReason;
        return handle;
    }

    public String getAnalysisRunId() {
        return analysisRunId;
    }

    public void setAnalysisRunId(String analysisRunId) {
        this.analysisRunId = analysisRunId;
    }

    public String getEngine() {
        return engine;
    }

    public void setEngine(String engine) {
        this.engine = engine;
    }

    public AnalysisState getState() {
        return state;
    }

    public void setState(AnalysisState state) {
        this.state = state;
    }

    public String getRequestedEngine() {
        return requestedEngine;
    }

    public void setRequestedEngine(String requestedEngine) {
        this.requestedEngine = requestedEngine;
    }

    public String getEffectiveEngine() {
        return effectiveEngine;
    }

    public void setEffectiveEngine(String effectiveEngine) {
        this.effectiveEngine = effectiveEngine;
    }

    public String getDegradedReason() {
        return degradedReason;
    }

    public void setDegradedReason(String degradedReason) {
        this.degradedReason = degradedReason;
    }
}
