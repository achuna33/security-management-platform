package com.codeaudit.code_audit_backend.agent;

import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SecurityAgentVerificationPlannerTest {

    @Test
    void fallsBackToLocalVerifierWhenWorkerDoesNotSupportTemplate() {
        SecurityAgentStaticVerifier localVerifier = new SecurityAgentStaticVerifier() {
            @Override
            public boolean supports(SecurityAgentCandidate candidate) {
                return true;
            }

            @Override
            public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                                    SecurityAgentCandidate candidate) {
                return SecurityAgentVerifyResult.builder()
                        .fingerprint(candidate.getFingerprint())
                        .queryKey("LOCAL.STATIC_V0")
                        .queryVersion("test")
                        .status(SecurityAgentVerificationStatus.VERIFIED.value())
                        .evidenceLevel(SecurityAgentEvidenceLevel.E3.value())
                        .reasonCode("LOCAL_VERIFIED")
                        .reason("local")
                        .build();
            }
        };
        SecurityAgentVerificationPlanner planner = new SecurityAgentVerificationPlanner(
                Collections.singletonList(localVerifier), null, new UnsupportedTemplateWorkerClient());

        SecurityAgentVerificationPlanResult result = planner.verify(null,
                Collections.singletonList(SecurityAgentCandidate.builder()
                        .module(SecurityAgentModules.AUTHZ)
                        .ruleKey("AUTHZ_MISSING_MUTATION_GUARD")
                        .ruleVersion("2026.07.1")
                        .fingerprint("agent|fallback")
                        .evidenceLevel(SecurityAgentEvidenceLevel.E1.value())
                        .verificationStatus(SecurityAgentVerificationStatus.STATIC_DETECTED.value())
                        .evidenceJson("{}")
                        .build()));

        assertEquals(1, result.getVerifiedCount());
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(),
                result.getCandidates().get(0).getVerificationStatus());
        assertEquals("LOCAL_VERIFIED",
                com.alibaba.fastjson2.JSON.parseObject(result.getCandidates().get(0).getEvidenceJson())
                        .getJSONObject("facts").getString("verificationReasonCode"));
    }

    private static final class UnsupportedTemplateWorkerClient extends SecurityAgentVerifyWorkerClient {
        @Override
        public boolean available() {
            return true;
        }

        @Override
        public boolean isFallbackToStatic() {
            return true;
        }

        @Override
        public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                                SecurityAgentCandidate candidate) {
            return SecurityAgentVerifyResult.builder()
                    .fingerprint(candidate.getFingerprint())
                    .queryKey("WORKER.STATIC_V1")
                    .queryVersion("test")
                    .status(SecurityAgentVerificationStatus.INCONCLUSIVE.value())
                    .evidenceLevel(SecurityAgentEvidenceLevel.E2.value())
                    .reasonCode("UNSUPPORTED_TEMPLATE")
                    .reason("unsupported")
                    .build();
        }
    }
}
