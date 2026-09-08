package com.codeaudit.code_audit_backend.analysis.rule;

import lombok.Builder;
import lombok.Data;

import java.util.List;

@Data
@Builder
public class JavaDeepRulePack {
    private String schemaVersion;
    private String version;
    private String source;
    private List<JavaDeepRuleSpec> rules;
}
