package com.codeaudit.code_audit_backend.agent;

import java.util.Collections;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthorizationDependencyBypassStaticVerifierTest {

    private final AuthorizationDependencyBypassStaticVerifier verifier =
            new AuthorizationDependencyBypassStaticVerifier();

    @Test
    void verifiesStructuredDependencyBypassEvidence() throws Exception {
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "dependency-authz-bypass", 1);
        evidence.put("dependencyEcosystem", "Maven");
        evidence.put("dependencyPackage", "org.springframework.security:spring-security-web");
        evidence.put("dependencyVersion", "5.6.0");
        evidence.put("dependencySourcePath", "pom.xml");
        evidence.put("dependencyResolutionSource", "pom");
        evidence.put("dependencyResolutionConfidence", "high");
        evidence.put("authUsageMatched", true);
        evidence.put("matchedFindingCount", 1);
        evidence.put("matchedVulnIds", Collections.singletonList("GHSA-1111-2222-3333"));
        evidence.put("matchedSummaries", Collections.singletonList(
                "Authentication bypass in Spring Security"));
        evidence.put("vulnerabilitySeverity", "HIGH");
        evidence.put("vulnerabilityPublished", "2026-01-01");
        evidence.put("evidenceLevel", SecurityAgentEvidenceLevel.E3.value());

        SecurityAgentCandidate candidate = SecurityAgentCandidateSupport.candidate(
                SecurityAgentAnalysisContext.builder()
                        .projectId(7L)
                        .artifactSha256("abc")
                        .build(),
                SecurityAgentModules.AUTHZ,
                "AUTHZ_DEPENDENCY_BYPASS",
                "pom.xml",
                1,
                "org.springframework.security:spring-security-web|5.6.0|GHSA-1111-2222-3333",
                "鉴权依赖存在已知绕过漏洞",
                "HIGH",
                0.91D,
                "desc",
                "fix",
                evidence);

        SecurityAgentVerifyResult result = verifier.verify(null, candidate);

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("AUTHZ_DEPENDENCY_BYPASS.STATIC_V0", result.getQueryKey());
        assertEquals("AUTHZ_DEPENDENCY_BYPASS_CONFIRMED", result.getReasonCode());
        assertEquals(SecurityAgentEvidenceLevel.E3.value(), result.getEvidenceLevel());
        assertEquals("org.springframework.security:spring-security-web",
                result.getFacts().get("dependencyPackage"));
        assertEquals(1, result.getPath().size());
    }

    @Test
    void incompleteEvidenceStaysInconclusive() throws Exception {
        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module(SecurityAgentModules.AUTHZ)
                .ruleKey("AUTHZ_DEPENDENCY_BYPASS")
                .fingerprint("agent|dep")
                .filePath("pom.xml")
                .lineNumber(1)
                .evidenceLevel(SecurityAgentEvidenceLevel.E2.value())
                .evidenceJson("{}")
                .build();

        SecurityAgentVerifyResult result = verifier.verify(null, candidate);

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("AUTHZ_DEPENDENCY_FACTS_MISSING", result.getReasonCode());
        assertTrue(result.getFacts().containsKey("missingFacts"));
    }
}
