package com.codeaudit.code_audit_backend.agent;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SecurityAgentReviewerConfigClientTest {

    @Test
    void derivesConfigEndpointFromReviewEndpoint() {
        SecurityAgentReviewerConfigClient client =
                new SecurityAgentReviewerConfigClient(new ObjectMapper());
        ReflectionTestUtils.setField(
                client,
                "reviewEndpoint",
                "http://127.0.0.1:18082/api/security-agent/reviewer/review");

        assertEquals(
                "http://127.0.0.1:18082/api/security-agent/reviewer/config",
                client.configEndpoint());
    }
}
