package com.codeaudit.code_audit_backend.agent;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.RestTemplate;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HttpSecurityAgentReviewerTest {

    @Test
    void decisionsFilterRejectedCandidatesAndPreserveReasons() {
        HttpSecurityAgentReviewer reviewer = new HttpSecurityAgentReviewer();
        RestTemplate client = mock(RestTemplate.class);
        ReflectionTestUtils.setField(reviewer, "enabled", true);
        ReflectionTestUtils.setField(reviewer, "endpoint", "http://reviewer.internal/review");
        ReflectionTestUtils.setField(reviewer, "configuredRunMode", "STATIC_AI");
        ReflectionTestUtils.setField(reviewer, "client", client);
        when(client.exchange(
                eq("http://reviewer.internal/review"),
                eq(HttpMethod.POST),
                any(HttpEntity.class),
                eq(String.class)))
                .thenReturn(ResponseEntity.ok(
                        "{\"decisions\":["
                                + "{\"fingerprint\":\"kept\",\"decision\":\"ACCEPTED\","
                                + "\"reasonCode\":\"SUPPORTED\",\"reason\":\"evidence is sufficient\"},"
                                + "{\"fingerprint\":\"dropped\",\"decision\":\"REJECTED\","
                                + "\"reasonCode\":\"INSUFFICIENT\",\"reason\":\"missing path proof\"}],"
                                + "\"acceptedFingerprints\":[\"kept\"],"
                                + "\"rejectedFingerprints\":[\"dropped\"],"
                                + "\"capabilityGaps\":[],"
                                + "\"summary\":\"spring-ai-alibaba sidecar\"}"));

        SecurityAgentReviewResult result = reviewer.review(SecurityAgentReviewContext.builder()
                .runId(31L)
                .projectId(7L)
                .auditTaskId(9L)
                .runMode("STATIC_AI")
                .candidates(Arrays.asList(candidate("kept"), candidate("dropped")))
                .build());

        assertEquals("STATIC_AI", reviewer.runMode());
        assertEquals(1, result.getCandidates().size());
        assertEquals("kept", result.getCandidates().get(0).getFingerprint());
        assertEquals(2, result.getDecisions().size());
        assertEquals(SecurityAgentReviewStatus.REJECTED.value(),
                result.getDecisions().get(1).getStatus());
        assertEquals("spring-ai-alibaba sidecar", result.getSummary());
        assertTrue(result.getCapabilityGaps().isEmpty());
    }

    @Test
    void disabledReviewerFailsOpenAndReportsCapabilityGap() {
        HttpSecurityAgentReviewer reviewer = new HttpSecurityAgentReviewer();
        ReflectionTestUtils.setField(reviewer, "enabled", false);
        ReflectionTestUtils.setField(reviewer, "endpoint", "");
        ReflectionTestUtils.setField(reviewer, "configuredRunMode", "STATIC_AI");

        SecurityAgentReviewResult result = reviewer.review(SecurityAgentReviewContext.builder()
                .runMode("STATIC_AI")
                .candidates(Arrays.asList(candidate("kept"), candidate("kept-2")))
                .build());

        assertEquals(2, result.getCandidates().size());
        assertEquals(2, result.getDecisions().size());
        assertEquals(SecurityAgentReviewStatus.UNREVIEWED.value(),
                result.getDecisions().get(0).getStatus());
        assertEquals(1, result.getCapabilityGaps().size());
        assertTrue(result.getCapabilityGaps().get(0).contains("未启用"));
    }

    @Test
    void unknownFingerprintFailsOpenWithoutDroppingCandidates() {
        HttpSecurityAgentReviewer reviewer = new HttpSecurityAgentReviewer();
        RestTemplate client = mock(RestTemplate.class);
        ReflectionTestUtils.setField(reviewer, "enabled", true);
        ReflectionTestUtils.setField(reviewer, "endpoint", "http://reviewer.internal/review");
        ReflectionTestUtils.setField(reviewer, "configuredRunMode", "STATIC_AI");
        ReflectionTestUtils.setField(reviewer, "client", client);
        when(client.exchange(
                eq("http://reviewer.internal/review"),
                eq(HttpMethod.POST),
                any(HttpEntity.class),
                eq(String.class)))
                .thenReturn(ResponseEntity.ok(
                        "{\"decisions\":[{\"fingerprint\":\"unknown\","
                                + "\"decision\":\"REJECTED\"}],\"capabilityGaps\":[]}"));

        SecurityAgentReviewResult result = reviewer.review(SecurityAgentReviewContext.builder()
                .runMode("STATIC_AI")
                .candidates(Arrays.asList(candidate("kept"), candidate("kept-2")))
                .build());

        assertEquals(2, result.getCandidates().size());
        assertEquals("http reviewer failed", result.getSummary());
        assertTrue(result.getCapabilityGaps().get(0).contains("未知 fingerprint"));
    }

    @Test
    void probeReportsDegradedWhenSidecarUsesLocalFallback() {
        HttpSecurityAgentReviewer reviewer = new HttpSecurityAgentReviewer();
        RestTemplate client = mock(RestTemplate.class);
        ReflectionTestUtils.setField(reviewer, "enabled", true);
        ReflectionTestUtils.setField(reviewer, "endpoint", "http://reviewer.internal/review");
        ReflectionTestUtils.setField(reviewer, "configuredRunMode", "STATIC_AI");
        ReflectionTestUtils.setField(reviewer, "client", client);
        when(client.exchange(
                eq("http://reviewer.internal/review"),
                eq(HttpMethod.POST),
                any(HttpEntity.class),
                eq(String.class)))
                .thenReturn(ResponseEntity.ok(
                        "{\"acceptedFingerprints\":[],"
                                + "\"rejectedFingerprints\":[],"
                                + "\"capabilityGaps\":[\"模型复核未启用\"],"
                                + "\"summary\":\"local heuristic review\"}"));

        SecurityAgentReviewerStatus status = reviewer.probe();

        assertEquals("DEGRADED", status.getState());
        assertTrue(status.isConfigured());
        assertTrue(status.isReachable());
        assertEquals("local heuristic review", status.getSummary());
    }

    @Test
    void probeReportsDisabledWithoutConfiguration() {
        HttpSecurityAgentReviewer reviewer = new HttpSecurityAgentReviewer();
        ReflectionTestUtils.setField(reviewer, "enabled", false);
        ReflectionTestUtils.setField(reviewer, "endpoint", "");
        ReflectionTestUtils.setField(reviewer, "configuredRunMode", "STATIC_AI");

        SecurityAgentReviewerStatus status = reviewer.probe();

        assertEquals("DISABLED", status.getState());
        assertTrue(!status.isConfigured());
        assertTrue(!status.isReachable());
    }

    private SecurityAgentCandidate candidate(String fingerprint) {
        return SecurityAgentCandidate.builder()
                .module("CONFIG")
                .ruleKey("CONFIG_PLAINTEXT_SECRET")
                .fingerprint(fingerprint)
                .title("Plaintext secret")
                .severity("HIGH")
                .confidence(0.92D)
                .build();
    }
}
