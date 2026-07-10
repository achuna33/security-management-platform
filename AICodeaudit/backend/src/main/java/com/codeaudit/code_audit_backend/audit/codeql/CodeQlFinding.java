package com.codeaudit.code_audit_backend.audit.codeql;

import lombok.Data;

/**
 * CodeQL SARIF 解析后的单条 finding（MVP 需要的字段子集）。
 */
@Data
public class CodeQlFinding {
    private String ruleId;
    private String message;

    /**
     * SARIF: runs[0].results[].locations[].physicalLocation.artifactLocation.uri
     */
    private String fileUri;
    private Integer startLine;

    /**
     * SARIF: runs[0].results[].level（如 error/warning/note）
     */
    private String level;
}

