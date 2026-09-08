package com.codeaudit.code_audit_backend.agent.worker;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * security-agent verify 契约（S3-1）：批量验证提交载荷。
 * 响应 results 与 candidates 按下标对齐；单候选失败不拖垮整批（verifier 侧隔离为 INCONCLUSIVE）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class VerifyBatchRequest {
    private Long projectId;
    private Long runId;
    private Long auditTaskId;
    private String artifactPath;
    private String artifactSha256;
    private List<VerifyCandidate> candidates;
}
