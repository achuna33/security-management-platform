package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;

/**
 * python-analysis-worker {@code POST /worker/v1/symbol-at} 成功响应
 * （wire 与 contracts/worker-v1/schema/symbol-at-response.schema.json 对齐；
 * 语法错误 / 偏移未命中同样走 200，found=false）。
 */
@Data
public class PythonSymbolAtResponse {

    private String entryName;
    private String language;
    private Boolean found;
    private String kind;
    private String name;
    private String base;
    private String pkg;
    private Integer declLine;
    private String message;

    public boolean isFound() {
        return Boolean.TRUE.equals(found);
    }

    public int declLineOrZero() {
        return declLine != null ? declLine : 0;
    }
}
