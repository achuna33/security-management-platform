package com.codeaudit.javaanalysisworker.heartbeat;

import com.codeaudit.javaanalysisworker.service.AnalysisRunStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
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
        AtomicInteger hits = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/engine-heartbeat", exchange -> {
            hits.incrementAndGet();
            token.set(exchange.getRequestHeaders().getFirst("X-Heartbeat-Token"));
            InputStream in = exchange.getRequestBody();
            body.set(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            byte[] ok = "{\"accepted\":true,\"serverTime\":1,\"intervalSeconds\":15}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, ok.length);
            exchange.getResponseBody().write(ok);
            exchange.close();
        });
        server.start();
        int port = server.getAddress().getPort();
        AnalysisRunStore store = mock(AnalysisRunStore.class);
        when(store.snapshotMaxConcurrency()).thenReturn(2);
        when(store.snapshotActiveCount()).thenReturn(1);
        when(store.snapshotQueueDepth()).thenReturn(0);
        EngineHeartbeatClient client = new EngineHeartbeatClient(
                "http://127.0.0.1:" + port, "hb-secret", 15, 18083, store);
        assertTrue(client.sendOnce(false));
        assertEquals("hb-secret", token.get());
        JsonNode json = new ObjectMapper().readTree(body.get());
        assertEquals("JAVA_DEEP", json.get("engineCode").asText());
        assertTrue(json.get("instanceKey").asText().contains(":18083"));
        assertNotNull(json.get("bootId").asText());
        assertNotNull(json.get("hostname").asText());
        assertEquals(18083, json.get("port").asInt());
        assertEquals(1, hits.get());
    }

    @Test
    void emptyUrlDoesNotPost() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        EngineHeartbeatClient client = new EngineHeartbeatClient(
                "", "tok", 15, 18083, mock(AnalysisRunStore.class));
        assertFalse(client.sendOnce(false));
        assertEquals(0, hits.get());
    }

    @Test
    void stub5xxDoesNotThrow() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/engine-heartbeat", exchange -> {
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        server.start();
        int port = server.getAddress().getPort();
        EngineHeartbeatClient client = new EngineHeartbeatClient(
                "http://127.0.0.1:" + port, "tok", 15, 18083, mock(AnalysisRunStore.class));
        assertFalse(client.sendOnce(false));
    }
}
