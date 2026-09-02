package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class JavaDeepRulePreviewRequest {
    private String ruleName;
    private String ruleDescription;
    private String severity;
    private String ruleType;
    private String pattern;
    private Integer callChainLimit;
    private String javaDeepSourcePatterns;
    private String javaDeepSinkPatterns;
    private String javaDeepSanitizerPatterns;
    private String javaDeepOptionsJson;
    private String samplePath;
    private String sampleCode;
}
