package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class SecurityAgentReviewerRuntimeConfig {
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
}
