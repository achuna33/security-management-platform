package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * Go 高精度引擎规则试跑请求：单条规则 + 内联样例代码。
 */
@Data
public class GoDeepRulePreviewRequest {
    private String ruleName;
    private String ruleDescription;
    private String severity;
    private String ruleType;
    /** 规则代码（自定义规则）或内置检测器规则键 */
    private String pattern;
    private String methodSinkPattern;
    private String sourcePattern;
    private String sanitizerPattern;
    private String javaDeepOptionsJson;
    private String samplePath;
    private String sampleCode;
}
