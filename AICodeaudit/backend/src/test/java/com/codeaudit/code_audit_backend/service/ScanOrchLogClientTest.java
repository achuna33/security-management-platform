package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.SystemLogViewDTO;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;
import org.springframework.http.HttpStatus;

class ScanOrchLogClientTest {

    private ScanOrchLogClient client;
    private MockRestServiceServer server;

    @BeforeEach
    void setUp() {
        RestTemplate restTemplate = new RestTemplate();
        client = new ScanOrchLogClient(new ObjectMapper(), restTemplate);
        ReflectionTestUtils.setField(client, "baseUrl", "http://scan-orch:8090");
        ReflectionTestUtils.setField(client, "internalToken", "tok");
        server = MockRestServiceServer.createServer(restTemplate);
    }

    @Test
    void fetch_ok() {
        server.expect(requestTo("http://scan-orch:8090/internal/logs?type=scan&date=2026-04-01&lines=100"))
                .andExpect(method(HttpMethod.GET))
                .andExpect(header("X-Internal-Token", "tok"))
                .andRespond(withSuccess(
                        "{\"content\":\"hello\",\"resolvedFiles\":[\"scan.log\"],\"source\":\"scan-orch\"}",
                        MediaType.APPLICATION_JSON));

        SystemLogViewDTO dto = client.fetch("scan", LocalDate.of(2026, 4, 1), 100);
        assertEquals("hello", dto.getContent());
        assertEquals("scan-orch", dto.getSource());
        server.verify();
    }

    @Test
    void fetch_unauthorized() {
        server.expect(requestTo("http://scan-orch:8090/internal/logs?type=scan&date=2026-04-01&lines=100"))
                .andRespond(withStatus(HttpStatus.UNAUTHORIZED)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("{\"message\":\"invalid internal token\"}"));

        SystemLogViewDTO dto = client.fetch("scan", LocalDate.of(2026, 4, 1), 100);
        assertTrue(dto.getMessage().startsWith(ScanOrchLogClient.UNREACHABLE_PREFIX));
        assertTrue(dto.getMessage().contains("内部鉴权失败"));
        server.verify();
    }

    @Test
    void fetch_serverError() {
        server.expect(requestTo("http://scan-orch:8090/internal/logs?type=codeql&date=2026-04-01&lines=100"))
                .andRespond(withServerError());

        SystemLogViewDTO dto = client.fetch("codeql", LocalDate.of(2026, 4, 1), 100);
        assertTrue(dto.getMessage().startsWith(ScanOrchLogClient.UNREACHABLE_PREFIX));
        server.verify();
    }
}
