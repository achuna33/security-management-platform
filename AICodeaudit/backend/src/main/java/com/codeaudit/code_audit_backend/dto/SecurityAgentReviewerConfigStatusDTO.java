package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.Instant;

@Data
public class SecurityAgentReviewerConfigStatusDTO {
    private String state;
    private String provider;
    private String endpoint;
    private boolean apiKeyConfigured;
    private String modelName;
    private boolean modelEnabled;
    private double temperature;
    private boolean failOpen;
    private int maxCandidates;
    private double minConfidence;
    private boolean includeEvidence;
    private String message;
    private Instant updatedAt;
}
