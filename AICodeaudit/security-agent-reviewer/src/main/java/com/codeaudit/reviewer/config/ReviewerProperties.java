package com.codeaudit.reviewer.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "security-agent.reviewer")
public class ReviewerProperties {

    private String provider = "DASHSCOPE";
    private String endpoint = "";
    private String apiKey = "";
    private String chatModel = "qwen-plus";
    private double temperature = 0.1D;
    private boolean modelEnabled = false;
    private boolean failOpen = true;
    private int maxCandidates = 30;
    private double minConfidence = 0.75D;
    private boolean includeEvidence = true;
    private String adminToken = "";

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

    public String getChatModel() {
        return chatModel;
    }

    public void setChatModel(String chatModel) {
        this.chatModel = chatModel;
    }

    public double getTemperature() {
        return temperature;
    }

    public void setTemperature(double temperature) {
        this.temperature = temperature;
    }

    public boolean isModelEnabled() {
        return modelEnabled;
    }

    public void setModelEnabled(boolean modelEnabled) {
        this.modelEnabled = modelEnabled;
    }

    public boolean isFailOpen() {
        return failOpen;
    }

    public void setFailOpen(boolean failOpen) {
        this.failOpen = failOpen;
    }

    public int getMaxCandidates() {
        return maxCandidates;
    }

    public void setMaxCandidates(int maxCandidates) {
        this.maxCandidates = maxCandidates;
    }

    public double getMinConfidence() {
        return minConfidence;
    }

    public void setMinConfidence(double minConfidence) {
        this.minConfidence = minConfidence;
    }

    public boolean isIncludeEvidence() {
        return includeEvidence;
    }

    public void setIncludeEvidence(boolean includeEvidence) {
        this.includeEvidence = includeEvidence;
    }

    public String getAdminToken() {
        return adminToken;
    }

    public void setAdminToken(String adminToken) {
        this.adminToken = adminToken;
    }
}
