package com.codeaudit.aiauditworker.heartbeat;

import com.codeaudit.aiauditworker.service.AiAuditRunStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class EngineHeartbeatClientTest {

    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void sendOncePostsTokenAndRequiredFields() throws Exception {
        AtomicReference<String> token = new AtomicReference<String>();
        AtomicReference<String> body = new AtomicReference<String>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/engine-heartbeat", exchange -> {
            token.set(exchange.getRequestHeaders().getFirst("X-Heartbeat-Token"));
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] ok = "{\"accepted\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, ok.length);
            exchange.getResponseBody().write(ok);
            exchange.close();
        });
        server.start();
        AiAuditRunStore store = mock(AiAuditRunStore.class);
        when(store.snapshotMaxConcurrency()).thenReturn(2);
        when(store.snapshotActiveCount()).thenReturn(0);
        when(store.snapshotQueueDepth()).thenReturn(0);
        EngineHeartbeatClient client = new EngineHeartbeatClient(
                "http://127.0.0.1:" + server.getAddress().getPort(), "hb-secret", 15, 18086, store);
        assertTrue(client.sendOnce(false));
        assertEquals("hb-secret", token.get());
        JsonNode json = new ObjectMapper().readTree(body.get());
        assertEquals("AI_MEM", json.get("engineCode").asText());
        assertTrue(json.get("instanceKey").asText().contains(":18086"));
        assertNotNull(json.get("bootId").asText());
        assertNotNull(json.get("hostname").asText());
        assertEquals(18086, json.get("port").asInt());
    }

    @Test
    void emptyUrlDoesNotPost() {
        EngineHeartbeatClient client = new EngineHeartbeatClient("", "tok", 15, 18086, mock(AiAuditRunStore.class));
        assertFalse(client.sendOnce(false));
    }

    @Test
    void stub5xxDoesNotThrow() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/engine-heartbeat", exchange -> {
            hits.incrementAndGet();
            exchange.sendResponseHeaders(500, -1);
            exchange.close();
        });
        server.start();
        EngineHeartbeatClient client = new EngineHeartbeatClient(
                "http://127.0.0.1:" + server.getAddress().getPort(), "tok", 15, 18086, mock(AiAuditRunStore.class));
        assertFalse(client.sendOnce(false));
        assertEquals(1, hits.get());
    }
}
