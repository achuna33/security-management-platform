package com.codeaudit.code_audit_backend.engine;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.ScanStageBaselineService;
import com.codeaudit.code_audit_backend.controller.SystemMonitorController;
import com.codeaudit.code_audit_backend.service.ConnectionStatusService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class EngineMonitorQueryTest {

    private InMemoryEngineInstanceStore instances;
    private InMemoryEngineInstanceEventStore events;
    private EngineRegistryService service;
    private MockMvc queryMvc;
    private MockMvc ingestMvc;
    private EngineRegistryProperties properties;

    @BeforeEach
    void setUp() {
        instances = new InMemoryEngineInstanceStore();
        events = new InMemoryEngineInstanceEventStore();
        properties = new EngineRegistryProperties();
        properties.setHeartbeatToken("tok");
        properties.setEnabled(true);
        MutableClock clock = new MutableClock(Instant.parse("2026-09-18T01:00:00Z"));
        service = new EngineRegistryService(instances, events, properties, new ReachableProbe(false), clock);
        SystemMonitorController controller = new SystemMonitorController(
                mock(ConnectionStatusService.class), service, mock(ScanStageBaselineService.class));
        queryMvc = MockMvcBuilders.standaloneSetup(controller).build();
        ingestMvc = MockMvcBuilders.standaloneSetup(new EngineHeartbeatController(service, properties))
                .addFilters(new com.codeaudit.code_audit_backend.security.EngineHeartbeatTokenFilter(properties))
                .build();
    }

    @Test
    void emptyRegistryReturnsLegalEmptyStructure() throws Exception {
        MvcResult result = queryMvc.perform(get(EngineHeartbeatPaths.QUERY))
                .andExpect(status().isOk())
                .andReturn();
        JSONObject body = JSON.parseObject(result.getResponse().getContentAsString());
        assertNotNull(body.getJSONObject("summary"));
        assertEquals(Integer.valueOf(0), body.getJSONObject("summary").getInteger("total"));
        assertEquals(Integer.valueOf(0), body.getJSONObject("summary").getInteger("online"));
        assertEquals(Integer.valueOf(0), body.getJSONObject("summary").getInteger("offline"));
        JSONArray groups = body.getJSONArray("groups");
        assertNotNull(groups);
        assertEquals(0, groups.size());
    }

    @Test
    void afterIngestQueryShowsOnlineInstanceWithServerDerivedSourceIp() throws Exception {
        ingestMvc.perform(post(EngineHeartbeatPaths.INGEST)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, "tok")
                        .header("X-Forwarded-For", "203.0.113.9")
                        .with(request -> {
                            request.setRemoteAddr("172.18.0.7");
                            return request;
                        })
                        .content("{\"engineCode\":\"JAVA_DEEP\",\"instanceKey\":\"java-analysis-worker:18083\","
                                + "\"bootId\":\"boot-1\",\"hostname\":\"java-analysis-worker\",\"port\":18083,"
                                + "\"engineVersion\":\"1.4.0\",\"contractVersion\":\"worker-v1\","
                                + "\"maxConcurrency\":2,\"activeRuns\":1,\"queueDepth\":0}"))
                .andExpect(status().isOk());

        MvcResult result = queryMvc.perform(get(EngineHeartbeatPaths.QUERY))
                .andExpect(status().isOk())
                .andReturn();
        JSONObject body = JSON.parseObject(result.getResponse().getContentAsString());
        assertEquals(Integer.valueOf(1), body.getJSONObject("summary").getInteger("total"));
        assertEquals(Integer.valueOf(1), body.getJSONObject("summary").getInteger("online"));
        JSONObject instance = body.getJSONArray("groups").getJSONObject(0).getJSONArray("instances").getJSONObject(0);
        assertEquals("java-analysis-worker:18083", instance.getString("instanceKey"));
        assertEquals("ONLINE", instance.getString("status"));
        assertEquals("172.18.0.7", instance.getString("sourceIp"));
        assertEquals("1.4.0", instance.getString("engineVersion"));
        assertNotNull(instance.getString("lastHeartbeatAt"));
        assertNotNull(instance.getInteger("heartbeatAgeSeconds"));
        assertNotNull(instance.getString("startedAt"));
        assertEquals("JAVA_DEEP", body.getJSONArray("groups").getJSONObject(0).getString("engineCode"));
        assertTrue(body.getJSONArray("groups").getJSONObject(0).getString("engineName").contains("Java"));
    }

    @Test
    void eventsEndpointReturnsRecentTransitionsAndCapsLimit() throws Exception {
        ingestMvc.perform(post(EngineHeartbeatPaths.INGEST)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(EngineHeartbeatPaths.TOKEN_HEADER, "tok")
                        .content("{\"engineCode\":\"JAVA_DEEP\",\"instanceKey\":\"java-analysis-worker:18083\","
                                + "\"bootId\":\"boot-1\",\"hostname\":\"h\",\"port\":18083}"))
                .andExpect(status().isOk());
        MvcResult result = queryMvc.perform(get(EngineHeartbeatPaths.EVENTS).param("limit", "500"))
                .andExpect(status().isOk())
                .andReturn();
        JSONArray eventsJson = JSON.parseArray(result.getResponse().getContentAsString());
        assertEquals(1, eventsJson.size());
        assertEquals("REGISTERED", eventsJson.getJSONObject(0).getString("eventType"));
    }

    @Test
    void missingJwtIsUnauthorizedOnShippedQueryPath() throws Exception {
        SystemMonitorController controller = new SystemMonitorController(
                mock(ConnectionStatusService.class), service, mock(ScanStageBaselineService.class));
        MockMvc secured = MockMvcBuilders.standaloneSetup(controller)
                .addFilters(new RequireBearerFilter())
                .build();
        secured.perform(get(EngineHeartbeatPaths.QUERY))
                .andExpect(status().isUnauthorized());
        secured.perform(get(EngineHeartbeatPaths.EVENTS))
                .andExpect(status().isUnauthorized());
        secured.perform(get(EngineHeartbeatPaths.QUERY).header("Authorization", "Bearer test-jwt"))
                .andExpect(status().isOk());
    }

    /**
     * Mirrors SecurityConfig: /api/system-monitor/** requires authentication.
     * Full FilterChainProxy needs the Spring Security context; this filter encodes
     * the same rule the shipped config applies to these two paths.
     */
    static final class RequireBearerFilter implements Filter {
        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws java.io.IOException, javax.servlet.ServletException {
            HttpServletRequest req = (HttpServletRequest) request;
            HttpServletResponse res = (HttpServletResponse) response;
            String auth = req.getHeader("Authorization");
            if (auth == null || !auth.startsWith("Bearer ")) {
                res.setStatus(401);
                return;
            }
            chain.doFilter(request, response);
        }
    }
}
