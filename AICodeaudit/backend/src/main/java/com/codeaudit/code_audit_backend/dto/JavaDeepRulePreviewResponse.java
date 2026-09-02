package com.codeaudit.code_audit_backend.dto;

import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Map;

@Data
@Builder
public class JavaDeepRulePreviewResponse {
    private boolean success;
    private String message;
    private String rulePackVersion;
    private int findingCount;
    private int provenFindingCount;
    private int candidateFindingCount;
    private List<Map<String, Object>> findings;
    private Map<String, Object> metrics;
    private List<Object> warnings;
}
