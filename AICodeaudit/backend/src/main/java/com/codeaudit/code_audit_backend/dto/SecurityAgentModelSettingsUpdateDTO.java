package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class SecurityAgentModelSettingsUpdateDTO {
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
