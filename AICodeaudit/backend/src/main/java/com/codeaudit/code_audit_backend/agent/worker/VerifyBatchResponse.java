package com.codeaudit.code_audit_backend.agent.worker;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/** security-agent verify 契约（S3-1）：批量验证响应，results 与请求 candidates 下标对齐。 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class VerifyBatchResponse {
    private List<VerifyResult> results;
}
