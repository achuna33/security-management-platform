package com.codeaudit.code_audit_backend.analysis;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;
import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class AnalysisWarning {
    private String code;
    private String message;
    private String stage;
    private String severity;
    private Long ruleId;
    private Integer count;
    private String path;
    private Integer unresolvedClassCount;
    private List<String> sampleUnresolvedClasses;
    private String requestedClasspathMode;
    private String effectiveClasspathMode;
    private Map<String, Object> details;
}
