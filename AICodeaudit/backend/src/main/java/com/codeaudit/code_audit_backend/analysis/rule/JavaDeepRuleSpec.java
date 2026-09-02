package com.codeaudit.code_audit_backend.analysis.rule;

import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Map;

@Data
@Builder
public class JavaDeepRuleSpec {
    private String ruleCode;
    private String name;
    private String description;
    private String severity;
    private String type;
    private String kind;
    private String version;
    private List<String> sourceKinds;
    private List<String> sourcePatterns;
    private List<String> sinkPatterns;
    private List<String> sanitizerPatterns;
    private Map<String, Object> options;
}
