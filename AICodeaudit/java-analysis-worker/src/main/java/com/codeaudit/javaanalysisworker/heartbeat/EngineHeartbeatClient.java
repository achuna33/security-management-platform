package com.codeaudit.javaanalysisworker.heartbeat;

import com.codeaudit.javaanalysisworker.service.AnalysisRunStore;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Side-channel heartbeat. Failures are swallowed and never abort analysis.
 */
@Component
public class EngineHeartbeatClient {

    private static final Logger log = LoggerFactory.getLogger(EngineHeartbeatClient.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final String serverUrl;
    private final String token;
    private final String instanceSecret;
    private final int intervalSeconds;
    private final int port;
    private final AnalysisRunStore runStore;
    private final String bootId = UUID.randomUUID().toString();
    private final AtomicInteger failStreak = new AtomicInteger(0);
    // 累计口径（存活监控盲区修复）：连续计数成功即清零，散发性失败在日志里永远
    // 显示 (1)；累计数与最近成功时间随 payload.meta 上报，服务端可见通道抖动。
    private final AtomicInteger totalFails = new AtomicInteger(0);
    private final AtomicLong lastOkEpochMs = new AtomicLong(0);
    private volatile Thread loopThread;
    private volatile boolean running;

    public EngineHeartbeatClient(
            @Value("${worker.heartbeat.server-url:}") String serverUrl,
            @Value("${worker.heartbeat.token:}") String token,
            @Value("${worker.heartbeat.instance-secret:}") String instanceSecret,
            @Value("${worker.heartbeat.interval-seconds:15}") int intervalSeconds,
            @Value("${server.port:18083}") int port,
            AnalysisRunStore runStore) {
        this.serverUrl = serverUrl == null ? "" : serverUrl.trim();
        this.token = token == null ? "" : token;
        this.instanceSecret = instanceSecret == null ? "" : instanceSecret;
        this.intervalSeconds = Math.max(5, intervalSeconds);
        this.port = port;
        this.runStore = runStore;
    }

    @PostConstruct
    public void start() {
        if (!StringUtils.hasText(serverUrl)) {
            log.info("worker.heartbeat.server-url is empty; heartbeat client not started");
            return;
        }
        running = true;
        loopThread = new Thread(this::loop, "engine-heartbeat");
        loopThread.setDaemon(true);
        loopThread.start();
    }

    @PreDestroy
    public void stop() {
        running = false;
        // 先等循环线程退出（含 in-flight 的 normal 心跳落地），再发末次心跳：
        // 若 shutdown 心跳先于 in-flight normal 心跳到达，服务端会把它翻回 ONLINE（RESUMED），
        // 进程退出后被误判 HEARTBEAT_TIMEOUT 红牌并触发 critical 告警。
        if (loopThread != null) {
            loopThread.interrupt();
            try {
                loopThread.join(8500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        if (StringUtils.hasText(serverUrl)) {
            try {
                sendOnce(true);
            } catch (Exception e) {
                log.warn("final heartbeat failed: {}", e.getMessage());
            }
        }
    }

    public boolean sendOnce(boolean shuttingDown) {
        if (!StringUtils.hasText(serverUrl)) {
            return false;
        }
        HttpURLConnection connection = null;
        try {
            URL url = new URL(trimSlash(serverUrl) + "/internal/engine-heartbeat");
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(5000);
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json");
            if (StringUtils.hasText(token)) {
                connection.setRequestProperty("X-Heartbeat-Token", token);
            }
            // 安装命令接入的实例密钥（ADR-8）：服务端绑定后必须携带，防伪造心跳冒充实例
            if (StringUtils.hasText(instanceSecret)) {
                connection.setRequestProperty("X-Heartbeat-Instance-Secret", instanceSecret);
            }
            byte[] body = MAPPER.writeValueAsBytes(buildPayload(shuttingDown));
            connection.setFixedLengthStreamingMode(body.length);
            OutputStream out = connection.getOutputStream();
            out.write(body);
            out.close();
            int code = connection.getResponseCode();
            if (code >= 200 && code < 300) {
                failStreak.set(0);
                lastOkEpochMs.set(System.currentTimeMillis());
                return true;
            }
            recordFailure("HTTP " + code);
            return false;
        } catch (Exception e) {
            recordFailure(e.getMessage());
            return false;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    Map<String, Object> buildPayload(boolean shuttingDown) {
        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        String hostname = hostname();
        payload.put("engineCode", "JAVA_DEEP");
        payload.put("instanceKey", hostname + ":" + port);
        payload.put("bootId", bootId);
        payload.put("hostname", hostname);
        payload.put("port", Integer.valueOf(port));
        payload.put("engineVersion", "java-analysis-worker");
        payload.put("contractVersion", "worker-v1");
        payload.put("advertisedUrl", "http://" + hostname + ":" + port);
        payload.put("maxConcurrency", Integer.valueOf(runStore.snapshotMaxConcurrency()));
        payload.put("activeRuns", Integer.valueOf(runStore.snapshotActiveCount()));
        payload.put("queueDepth", Integer.valueOf(runStore.snapshotQueueDepth()));
        payload.put("shuttingDown", Boolean.valueOf(shuttingDown));
        Map<String, Object> meta = new LinkedHashMap<String, Object>();
        meta.put("hbFailsStreak", Integer.valueOf(failStreak.get()));
        meta.put("hbFailsTotal", Integer.valueOf(totalFails.get()));
        meta.put("hbLastOkEpochMs", Long.valueOf(lastOkEpochMs.get()));
        payload.put("meta", meta);
        return payload;
    }

    private void loop() {
        while (running) {
            sendOnce(false);
            long sleepMs = nextDelayMs();
            try {
                Thread.sleep(sleepMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private long nextDelayMs() {
        int fails = failStreak.get();
        long base = intervalSeconds * 1000L;
        if (fails > 0) {
            long backoff = Math.min(60_000L, base * (1L << Math.min(fails, 3)));
            return backoff;
        }
        double jitter = 0.8 + Math.random() * 0.4;
        return (long) (base * jitter);
    }

    private void recordFailure(String message) {
        int n = failStreak.incrementAndGet();
        int total = totalFails.incrementAndGet();
        if (n == 1 || n % 10 == 0) {
            String lastOk = lastOkEpochMs.get() == 0 ? "never"
                    : ((System.currentTimeMillis() - lastOkEpochMs.get()) / 1000) + "s ago";
            log.warn("engine heartbeat failed (streak={} total={} lastOk={}) {}", n, total, lastOk, message);
        }
    }

    private static String hostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "java-analysis-worker";
        }
    }

    private static String trimSlash(String url) {
        if (url.endsWith("/")) {
            return url.substring(0, url.length() - 1);
        }
        return url;
    }
}
