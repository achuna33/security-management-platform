package com.codeaudit.verifier.model;

import java.util.List;

/** security-agent verify 契约（S3-1）：批量验证响应，results 与 candidates 下标对齐。 */
public class VerifyBatchResponse {
    private List<VerifyResult> results;

    public VerifyBatchResponse() {
    }

    public VerifyBatchResponse(List<VerifyResult> results) {
        this.results = results;
    }

    public List<VerifyResult> getResults() {
        return results;
    }

    public void setResults(List<VerifyResult> results) {
        this.results = results;
    }
}
