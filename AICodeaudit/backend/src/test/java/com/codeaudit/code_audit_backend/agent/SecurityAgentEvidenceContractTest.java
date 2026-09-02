package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class SecurityAgentEvidenceContractTest {

    @Test
    void candidateSupportBuildsVersionedEvidenceBundle() {
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "token-decoded-without-signature-verification", 12);

        SecurityAgentCandidate candidate = SecurityAgentCandidateSupport.candidate(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .auditTaskId(9L)
                        .artifactSha256("abc")
                        .build(),
                SecurityAgentModules.CRYPTO_PRIVACY,
                "TOKEN_SIGNATURE_VERIFICATION_BYPASS",
                "src/Auth.java",
                12,
                "decode",
                "Token 被解析但未验证签名",
                "CRITICAL",
                0.98D,
                "desc",
                "fix",
                evidence);

        assertEquals(SecurityAgentVerificationStatus.STATIC_DETECTED.value(),
                candidate.getVerificationStatus());
        assertEquals(SecurityAgentEvidenceLevel.E1.value(), candidate.getEvidenceLevel());
        assertEquals("2026.07.1", candidate.getRuleVersion());

        JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
        assertEquals("1.0", bundle.getString("schemaVersion"));
        assertEquals("2026.07.1", bundle.getString("ruleVersion"));
        assertEquals("abc", bundle.getString("artifactSha256"));
        assertEquals("TOKEN_SIGNATURE_VERIFICATION_BYPASS", bundle.getString("ruleKey"));
        assertEquals("E1", bundle.getString("evidenceLevel"));
        assertEquals("token-decoded-without-signature-verification", bundle.getString("signal"));
        assertEquals(Boolean.FALSE, bundle.getJSONObject("redaction").getBoolean("applied"));
    }

    @Test
    void centralRedactorRemovesRawSensitiveFactAndReportsAppliedState() {
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "literal-secret", 3);
        evidence.put("value", "do-not-persist-this-secret");

        SecurityAgentCandidate candidate = SecurityAgentCandidateSupport.candidate(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .artifactSha256("abc")
                        .build(),
                SecurityAgentModules.CONFIG,
                "CONFIG_PLAINTEXT_SECRET",
                "application.yml",
                3,
                "password",
                "明文凭据",
                "HIGH",
                0.95D,
                "desc",
                "fix",
                evidence);

        assertFalse(candidate.getEvidenceJson().contains("do-not-persist-this-secret"));
        JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
        assertEquals("[REDACTED]", bundle.getJSONObject("facts").getString("value"));
        assertEquals(Boolean.TRUE, bundle.getJSONObject("redaction").getBoolean("applied"));
    }

    @Test
    void verificationStatusNormalizesLegacyValues() {
        assertEquals(SecurityAgentVerificationStatus.STATIC_DETECTED.value(),
                SecurityAgentVerificationStatus.normalize("STATIC_EVIDENCE"));
        assertEquals(SecurityAgentVerificationStatus.STATIC_DETECTED.value(),
                SecurityAgentVerificationStatus.normalize("static"));
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentVerificationStatus.normalize("verified"));
    }
}
