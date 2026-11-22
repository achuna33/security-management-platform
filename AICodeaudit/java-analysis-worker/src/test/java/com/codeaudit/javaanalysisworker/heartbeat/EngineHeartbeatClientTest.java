package com.codeaudit.javaanalysisworker.heartbeat;

import com.codeaudit.javaanalysisworker.service.AnalysisRunStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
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
                "http://127.0.0.1:" + port, "hb-secret", "", 15, 18083, store);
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
                "", "tok", "", 15, 18083, mock(AnalysisRunStore.class));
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
                "http://127.0.0.1:" + port, "tok", "", 15, 18083, mock(AnalysisRunStore.class));
        assertFalse(client.sendOnce(false));
    }

    // 回归：优雅停机时，末次 shutdown 心跳必须是最后一条到达服务端的心跳。
    // 若 in-flight 的 normal 心跳后到，服务端会把实例翻回 ONLINE（RESUMED），
    // 进程退出后被误判 HEARTBEAT_TIMEOUT 红牌并触发 critical 告警。
    @Test
    void stopWaitsForInFlightHeartbeatBeforeFinalShutdown() throws Exception {
        List<Boolean> received = Collections.synchronizedList(new ArrayList<Boolean>());
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        // 并发 executor：两条连接独立处理，记录顺序 = 到达顺序（串行会掩盖乱序）
        ExecutorService executor = Executors.newFixedThreadPool(2);
        server.setExecutor(executor);
        server.createContext("/internal/engine-heartbeat", exchange -> {
            InputStream in = exchange.getRequestBody();
            JsonNode json = new ObjectMapper().readTree(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            boolean shuttingDown = json.path("shuttingDown").asBoolean(false);
            if (!shuttingDown) {
                try {
                    Thread.sleep(300); // 模拟 in-flight normal 心跳网络延迟
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            received.add(shuttingDown);
            byte[] ok = "{\"accepted\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, ok.length);
            exchange.getResponseBody().write(ok);
            exchange.close();
        });
        server.start();
        int port = server.getAddress().getPort();
        EngineHeartbeatClient client = new EngineHeartbeatClient(
                "http://127.0.0.1:" + port, "hb-secret", "", 15, 18083, mock(AnalysisRunStore.class));
        client.start();
        Thread.sleep(50); // 让首条 normal 心跳处于 in-flight
        client.stop();
        executor.shutdownNow();
        assertTrue(received.size() >= 2, "expected >=2 heartbeats, got " + received.size());
        assertEquals(Boolean.TRUE, received.get(received.size() - 1),
                "final heartbeat must be shuttingDown=true");
    }

}
