package com.codeaudit.code_audit_backend.agent.worker;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * security-agent verify 契约（contractVersion=security-agent-verify-1）：
 * 候选载荷，与 verifier 侧 model.CandidateDto 字段一一对应。
 * golden fixtures 见 contracts/worker-v1/security-agent/。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class VerifyCandidate {
    private String module;
    private String ruleKey;
    private String ruleVersion;
    private String fingerprint;
    private String filePath;
    private Integer lineNumber;
    private Double confidence;
    private String evidenceLevel;
    private String verificationStatus;
    private String evidenceJson;
}
