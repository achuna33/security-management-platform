package com.codeaudit.code_audit_backend.agent;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;
import org.springframework.http.client.SimpleClientHttpRequestFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;
import static org.springframework.http.HttpMethod.GET;
import static org.springframework.http.HttpMethod.POST;

class SecurityAgentVerifyWorkerClientTest {

    @Test
    void parsesWorkerResultAndSendsTokenHeader() {
        SecurityAgentVerifyWorkerClient client = new SecurityAgentVerifyWorkerClient();
        ReflectionTestUtils.setField(client, "enabled", true);
        ReflectionTestUtils.setField(client, "endpoint", "http://worker.local");
        ReflectionTestUtils.setField(client, "token", "secret-token");
        ReflectionTestUtils.setField(client, "fallbackToStatic", true);

        RestTemplate restTemplate = new RestTemplate(new SimpleClientHttpRequestFactory());
        MockRestServiceServer server = MockRestServiceServer.bindTo(restTemplate).build();
        ReflectionTestUtils.setField(client, "restTemplate", restTemplate);

        server.expect(ExpectedCount.once(), requestTo("http://worker.local/worker/v1/security-agent/verify"))
                .andExpect(method(POST))
                .andExpect(header("X-Worker-Token", "secret-token"))
                .andRespond(withSuccess("{"
                        + "\"fingerprint\":\"fp-1\","
                        + "\"queryKey\":\"TOKEN_SIGNATURE_BYPASS.STATIC_V1\","
                        + "\"queryVersion\":\"2026.07.v1\","
                        + "\"status\":\"VERIFIED\","
                        + "\"evidenceLevel\":\"E3\","
                        + "\"reasonCode\":\"TOKEN_SIGNATURE_BYPASS_CONFIRMED\","
                        + "\"reason\":\"ok\","
                        + "\"facts\":{\"a\":1},"
                        + "\"path\":[{\"kind\":\"TOKEN_PARSE\"}],"
                        + "\"limitations\":[\"x\"]"
                        + "}", MediaType.APPLICATION_JSON));

        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module(SecurityAgentModules.CRYPTO_PRIVACY)
                .ruleKey("TOKEN_SIGNATURE_VERIFICATION_BYPASS")
                .ruleVersion("2026.07.1")
                .fingerprint("fp-1")
                .filePath("src/demo/TokenService.java")
                .lineNumber(4)
                .confidence(0.9D)
                .evidenceLevel("E1")
                .verificationStatus(SecurityAgentVerificationStatus.STATIC_DETECTED.value())
                .evidenceJson("{}")
                .build();

        SecurityAgentVerifyResult result = client.verify(SecurityAgentAnalysisContext.builder()
                .projectId(7L)
                .runId(11L)
                .auditTaskId(13L)
                .artifactPath(null)
                .artifactSha256("abc")
                .build(), candidate);

        server.verify();
        assertEquals("VERIFIED", result.getStatus());
        assertEquals("TOKEN_SIGNATURE_BYPASS_CONFIRMED", result.getReasonCode());
        assertEquals("TOKEN_SIGNATURE_BYPASS.STATIC_V1", result.getQueryKey());
    }

    @Test
    void pollsAsyncWorkerRunWhenAsyncEnabled() {
        SecurityAgentVerifyWorkerClient client = new SecurityAgentVerifyWorkerClient();
        ReflectionTestUtils.setField(client, "enabled", true);
        ReflectionTestUtils.setField(client, "endpoint", "http://worker.local");
        ReflectionTestUtils.setField(client, "token", "secret-token");
        ReflectionTestUtils.setField(client, "fallbackToStatic", true);
        ReflectionTestUtils.setField(client, "asyncEnabled", true);
        ReflectionTestUtils.setField(client, "asyncPollIntervalMs", 100);
        ReflectionTestUtils.setField(client, "asyncMaxWaitMs", 1000);

        RestTemplate restTemplate = new RestTemplate(new SimpleClientHttpRequestFactory());
        MockRestServiceServer server = MockRestServiceServer.bindTo(restTemplate).build();
        ReflectionTestUtils.setField(client, "restTemplate", restTemplate);

        server.expect(ExpectedCount.once(), requestTo("http://worker.local/worker/v1/security-agent/runs"))
                .andExpect(method(POST))
                .andExpect(header("X-Worker-Token", "secret-token"))
                .andRespond(withSuccess("{\"runId\":\"worker-run-1\",\"state\":\"QUEUED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(ExpectedCount.once(), requestTo("http://worker.local/worker/v1/security-agent/runs/worker-run-1"))
                .andExpect(method(GET))
                .andRespond(withSuccess("{\"runId\":\"worker-run-1\",\"state\":\"COMPLETED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(ExpectedCount.once(), requestTo("http://worker.local/worker/v1/security-agent/runs/worker-run-1/result"))
                .andExpect(method(GET))
                .andRespond(withSuccess("{"
                        + "\"fingerprint\":\"fp-async\","
                        + "\"queryKey\":\"CRYPTO_PRIVACY_STATIC_V1\","
                        + "\"queryVersion\":\"2026.07.v1\","
                        + "\"status\":\"VERIFIED\","
                        + "\"evidenceLevel\":\"E4\","
                        + "\"reasonCode\":\"PRIVACY_MASKING_NOOP_REPRODUCED\""
                        + "}", MediaType.APPLICATION_JSON));

        SecurityAgentVerifyResult result = client.verify(SecurityAgentAnalysisContext.builder()
                .projectId(7L)
                .runId(11L)
                .auditTaskId(13L)
                .artifactPath(null)
                .artifactSha256("abc")
                .build(), candidate("fp-async"));

        server.verify();
        assertEquals("VERIFIED", result.getStatus());
        assertEquals("E4", result.getEvidenceLevel());
        assertEquals("PRIVACY_MASKING_NOOP_REPRODUCED", result.getReasonCode());
        assertEquals("CRYPTO_PRIVACY_STATIC_V1", result.getQueryKey());
    }

    private SecurityAgentCandidate candidate(String fingerprint) {
        return SecurityAgentCandidate.builder()
                .module(SecurityAgentModules.CRYPTO_PRIVACY)
                .ruleKey("TOKEN_SIGNATURE_VERIFICATION_BYPASS")
                .ruleVersion("2026.07.1")
                .fingerprint(fingerprint)
                .filePath("src/demo/TokenService.java")
                .lineNumber(4)
                .confidence(0.9D)
                .evidenceLevel("E1")
                .verificationStatus(SecurityAgentVerificationStatus.STATIC_DETECTED.value())
                .evidenceJson("{}")
                .build();
    }
}
