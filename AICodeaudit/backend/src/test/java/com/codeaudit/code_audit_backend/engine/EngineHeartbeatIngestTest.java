package com.codeaudit.code_audit_backend.engine;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.security.EngineHeartbeatTokenFilter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class EngineHeartbeatIngestTest {

    private static final String TOKEN = "test-heartbeat-token";
    private static final String PATH = EngineHeartbeatPaths.INGEST;

    private InMemoryEngineInstanceStore instances;
    private InMemoryEngineInstanceEventStore events;
    private EngineRegistryProperties properties;
    private EngineRegistryService service;
    private EngineHeartbeatController controller;
    private EngineHeartbeatTokenFilter filter;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        instances = new InMemoryEngineInstanceStore();
        events = new InMemoryEngineInstanceEventStore();
        properties = new EngineRegistryProperties();
        properties.setEnabled(true);
        properties.setHeartbeatToken(TOKEN);
        properties.setTrustedProxy(false);
        properties.setAllowedCodes(EngineRegistryProperties.DEFAULT_ALLOWED_CODES);
        MutableClock clock = new MutableClock(Instant.parse("2026-09-18T01:00:00Z"));
        service = new EngineRegistryService(instances, events, properties, new ReachableProbe(false), clock);
        controller = new EngineHeartbeatController(service, properties);
        filter = new EngineHeartbeatTokenFilter(properties);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .addFilters(filter)
                .build();
    }

    @Test
    void heartbeatV1FixtureRoundTripsThroughShippedIngest() throws Exception {
        java.nio.file.Path fixture = Paths.get("..", "contracts", "heartbeat-v1", "fixtures", "heartbeat.request.json");
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.isRegularFile(fixture), "heartbeat.request.json");
        String requestJson = new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8);
        MvcResult result = mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .content(requestJson))
                .andExpect(status().isOk())
                .andReturn();
        JSONObject body = JSON.parseObject(result.getResponse().getContentAsString());
        assertEquals(Boolean.TRUE, body.getBoolean("accepted"));
        assertTrue(body.containsKey("serverTime"));
        assertTrue(body.containsKey("intervalSeconds"));
        assertEquals(3, body.size());
        JSONObject request = JSON.parseObject(requestJson);
        assertEquals(request.getString("engineCode"), instances.findAll().get(0).getEngineCode());
        assertEquals(request.getString("instanceKey"), instances.findAll().get(0).getInstanceKey());
    }

    @Test
    void acceptedHeartbeatReturnsAckOnlyAndWritesOnlineRow() throws Exception {
        MvcResult result = mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .with(request -> {
                            request.setRemoteAddr("172.18.0.7");
                            return request;
                        })
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isOk())
                .andReturn();
        JSONObject body = JSON.parseObject(result.getResponse().getContentAsString());
        assertEquals(Boolean.TRUE, body.getBoolean("accepted"));
        assertNotNull(body.getLong("serverTime"));
        assertEquals(Integer.valueOf(15), body.getInteger("intervalSeconds"));
        assertEquals(3, body.size());
        assertFalse(body.containsKey("commands"));
        assertFalse(body.containsKey("config"));
        assertEquals(1, instances.findAll().size());
        assertEquals("ONLINE", instances.findAll().get(0).getStatus());
        assertEquals("172.18.0.7", instances.findAll().get(0).getSourceIp());
        assertEquals(1L, events.count());
    }

    @Test
    void missingTokenIs401AndDoesNotWrite() throws Exception {
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isUnauthorized());
        assertEquals(0, instances.findAll().size());
        assertEquals(0L, events.count());
    }

    @Test
    void wrongTokenIs401AndDoesNotWrite() throws Exception {
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, "wrong-token")
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isUnauthorized());
        assertEquals(0, instances.findAll().size());
        assertEquals(0L, events.count());
    }

    @Test
    void emptyConfiguredTokenNeverAdmits() throws Exception {
        properties.setHeartbeatToken("");
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, "")
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, "anything")
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isUnauthorized());
        assertEquals(0, instances.findAll().size());
    }

    @Test
    void oversizedBodyIs400AndDoesNotWrite() throws Exception {
        StringBuilder sb = new StringBuilder(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1"));
        sb.setLength(sb.length() - 1);
        sb.append(",\"engineVersion\":\"");
        for (int i = 0; i < 5000; i++) {
            sb.append('x');
        }
        sb.append("\"}");
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .content(sb.toString()))
                .andExpect(status().isBadRequest());
        assertEquals(0, instances.findAll().size());
        assertEquals(0L, events.count());
    }

    @Test
    void unknownEngineCodeIs400AndDoesNotWrite() throws Exception {
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .content(validBody("NOT_A_REAL_ENGINE", "host:1", "boot-1")))
                .andExpect(status().isBadRequest());
        assertEquals(0, instances.findAll().size());
    }

    @Test
    void overlongFieldIs400AndDoesNotWrite() throws Exception {
        String longKey = String.join("", Collections.nCopies(129, "k"));
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .content(validBody("JAVA_DEEP", longKey, "boot-1")))
                .andExpect(status().isBadRequest());
        assertEquals(0, instances.findAll().size());
    }

    @Test
    void disabledRegistryReturns503() throws Exception {
        properties.setEnabled(false);
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isServiceUnavailable());
        assertEquals(0, instances.findAll().size());
    }

    @Test
    void defaultConfigIgnoresForgedXForwardedFor() throws Exception {
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .header("X-Forwarded-For", "203.0.113.9")
                        .with(request -> {
                            request.setRemoteAddr("10.0.0.5");
                            return request;
                        })
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isOk());
        assertEquals("10.0.0.5", instances.findAll().get(0).getSourceIp());
        assertTrue(!"203.0.113.9".equals(instances.findAll().get(0).getSourceIp()));
    }

    @Test
    void trustedProxyUsesFirstXffHop() throws Exception {
        properties.setTrustedProxy(true);
        mockMvc.perform(post(PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, TOKEN)
                        .header("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
                        .with(request -> {
                            request.setRemoteAddr("10.0.0.5");
                            return request;
                        })
                        .content(validBody("JAVA_DEEP", "java-analysis-worker:18083", "boot-1")))
                .andExpect(status().isOk());
        assertEquals("203.0.113.9", instances.findAll().get(0).getSourceIp());
    }

    private static String validBody(String engineCode, String instanceKey, String bootId) {
        return "{\"engineCode\":\"" + engineCode + "\",\"instanceKey\":\"" + instanceKey
                + "\",\"bootId\":\"" + bootId + "\",\"hostname\":\"java-analysis-worker\",\"port\":18083"
                + ",\"engineVersion\":\"1.4.0\",\"contractVersion\":\"worker-v1\""
                + ",\"advertisedUrl\":\"http://java-analysis-worker:18083\""
                + ",\"maxConcurrency\":2,\"activeRuns\":1,\"queueDepth\":0}";
    }
}
