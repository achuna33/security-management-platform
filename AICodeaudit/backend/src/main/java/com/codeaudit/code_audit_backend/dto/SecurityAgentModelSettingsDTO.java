package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class SecurityAgentModelSettingsDTO {
    private String provider;
    private String endpoint;
    private boolean apiKeyConfigured;
    private String apiKeyMasked;
    private String modelName;
    private boolean modelEnabled;
    private double temperature;
    private boolean failOpen;
    private int maxCandidates;
    private double minConfidence;
    private boolean includeEvidence;
    private LocalDateTime updatedAt;
    private SecurityAgentReviewerConfigStatusDTO reviewerStatus;
}
