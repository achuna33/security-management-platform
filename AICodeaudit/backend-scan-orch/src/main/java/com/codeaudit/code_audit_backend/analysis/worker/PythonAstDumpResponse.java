package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;

/**
 * python-analysis-worker {@code POST /worker/v1/ast-dump} 成功响应
 * （wire 与 contracts/worker-v1/schema/ast-dump-response.schema.json 对齐；
 * 源码语法错误同样走 200，parseError=true）。
 */
@Data
public class PythonAstDumpResponse {

    private String entryName;
    private String language;
    private String astText;
    private String parser;
    private String mode;
    private Boolean parseError;
    private Boolean truncated;

    public boolean isParseError() {
        return Boolean.TRUE.equals(parseError);
    }

    public boolean isTruncated() {
        return Boolean.TRUE.equals(truncated);
    }
}
