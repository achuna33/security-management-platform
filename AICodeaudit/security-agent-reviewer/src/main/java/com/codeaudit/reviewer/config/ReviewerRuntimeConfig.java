package com.codeaudit.reviewer.config;

import java.time.Instant;

public class ReviewerRuntimeConfig {

    private final String provider;
    private final String endpoint;
    private final String apiKey;
    private final String modelName;
    private final boolean modelEnabled;
    private final double temperature;
    private final boolean failOpen;
    private final int maxCandidates;
    private final double minConfidence;
    private final boolean includeEvidence;
    private final Instant updatedAt;

    public ReviewerRuntimeConfig(String provider,
                                 String endpoint,
                                 String apiKey,
                                 String modelName,
                                 boolean modelEnabled,
                                 double temperature,
                                 boolean failOpen,
                                 int maxCandidates,
                                 double minConfidence,
                                 boolean includeEvidence,
                                 Instant updatedAt) {
        this.provider = provider;
        this.endpoint = endpoint;
        this.apiKey = apiKey;
        this.modelName = modelName;
        this.modelEnabled = modelEnabled;
        this.temperature = temperature;
        this.failOpen = failOpen;
        this.maxCandidates = maxCandidates;
        this.minConfidence = minConfidence;
        this.includeEvidence = includeEvidence;
        this.updatedAt = updatedAt;
    }

    public String getProvider() {
        return provider;
    }

    public String getEndpoint() {
        return endpoint;
    }

    public String getApiKey() {
        return apiKey;
    }

    public String getModelName() {
        return modelName;
    }

    public boolean isModelEnabled() {
        return modelEnabled;
    }

    public double getTemperature() {
        return temperature;
    }

    public boolean isFailOpen() {
        return failOpen;
    }

    public int getMaxCandidates() {
        return maxCandidates;
    }

    public double getMinConfidence() {
        return minConfidence;
    }

    public boolean isIncludeEvidence() {
        return includeEvidence;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
