package com.codeaudit.reviewer.model;

public class ReviewerConfigRequest {

    private String provider;
    private String endpoint;
    private String apiKey;
    private Boolean clearApiKey;
    private String modelName;
    private Boolean modelEnabled;
    private Double temperature;
    private Boolean failOpen;
    private Integer maxCandidates;
    private Double minConfidence;
    private Boolean includeEvidence;

    public String getProvider() {
        return provider;
    }

    public void setProvider(String provider) {
        this.provider = provider;
    }

    public String getEndpoint() {
        return endpoint;
    }

    public void setEndpoint(String endpoint) {
        this.endpoint = endpoint;
    }

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String apiKey) {
        this.apiKey = apiKey;
    }

    public Boolean getClearApiKey() {
        return clearApiKey;
    }

    public void setClearApiKey(Boolean clearApiKey) {
        this.clearApiKey = clearApiKey;
    }

    public String getModelName() {
        return modelName;
    }

    public void setModelName(String modelName) {
        this.modelName = modelName;
    }

    public Boolean getModelEnabled() {
        return modelEnabled;
    }

    public void setModelEnabled(Boolean modelEnabled) {
        this.modelEnabled = modelEnabled;
    }

    public Double getTemperature() {
        return temperature;
    }

    public void setTemperature(Double temperature) {
        this.temperature = temperature;
    }

    public Boolean getFailOpen() {
        return failOpen;
    }

    public void setFailOpen(Boolean failOpen) {
        this.failOpen = failOpen;
    }

    public Integer getMaxCandidates() {
        return maxCandidates;
    }

    public void setMaxCandidates(Integer maxCandidates) {
        this.maxCandidates = maxCandidates;
    }

    public Double getMinConfidence() {
        return minConfidence;
    }

    public void setMinConfidence(Double minConfidence) {
        this.minConfidence = minConfidence;
    }

    public Boolean getIncludeEvidence() {
        return includeEvidence;
    }

    public void setIncludeEvidence(Boolean includeEvidence) {
        this.includeEvidence = includeEvidence;
    }
}
