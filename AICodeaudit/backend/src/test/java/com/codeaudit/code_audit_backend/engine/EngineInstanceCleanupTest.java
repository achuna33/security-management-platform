package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.model.EngineInstanceEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 离线实例记录治理：只删 OFFLINE、按天/引擎过滤、保留优雅停机、dry-run。 */
class EngineInstanceCleanupTest {

    private InMemoryEngineInstanceStore instances;
    private InMemoryEngineInstanceEventStore events;
    private MutableClock clock;
    private EngineRegistryService service;

    @BeforeEach
    void setUp() {
        instances = new InMemoryEngineInstanceStore();
        events = new InMemoryEngineInstanceEventStore();
        EngineRegistryProperties properties = new EngineRegistryProperties();
        properties.setHealthProbeEnabled(false);
        clock = new MutableClock(Instant.parse("2026-11-10T08:00:00Z"));
        service = new EngineRegistryService(instances, events, properties,
                new ReachableProbe(false), clock);
    }

    @Test
    void cleanupDeletesOnlyOfflineOlderThanDays() {
        seed("old-off", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 30);
        seed("fresh-off", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 1);
        seed("online", EngineInstance.STATUS_ONLINE, null, 30);

        Map<String, Object> result = service.cleanupOfflineInstances(null, 7, true, false);
        assertEquals(1, result.get("deleted"));
        // 剩余：fresh-off（离线未超期）+ online（在线永不删）
        assertEquals(2, instances.findAll().size());
        for (EngineInstance row : instances.findAll()) {
            assertEquals(false, "old-off".equals(row.getHostname()));
        }
    }

    @Test
    void cleanupRespectsEngineFilter() {
        seed("py-off", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 30, "PYTHON_SAST");
        seed("java-off", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 30, "JAVA_DEEP");

        Map<String, Object> result = service.cleanupOfflineInstances("PYTHON_SAST", 7, true, false);
        assertEquals(1, result.get("deleted"));
        assertEquals(1, instances.findAll().size());
        assertEquals("JAVA_DEEP", instances.findAll().get(0).getEngineCode());
    }

    @Test
    void keepGracefulShieldsShutdownRecords() {
        seed("graceful", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_SHUTDOWN, 30);
        Map<String, Object> kept = service.cleanupOfflineInstances(null, 7, true, false);
        assertEquals(0, kept.get("deleted"));

        Map<String, Object> purged = service.cleanupOfflineInstances(null, 7, false, false);
        assertEquals(1, purged.get("deleted"));
    }

    @Test
    void dryRunCountsOnlyAndEventsDeletedTogether() {
        seed("old-off", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 30);
        Map<String, Object> preview = service.cleanupOfflineInstances(null, 7, true, true);
        assertEquals(1, preview.get("matched"));
        assertEquals(0, preview.get("deleted"));
        assertEquals(Boolean.TRUE, preview.get("dryRun"));
        assertEquals(1, instances.findAll().size());

        service.cleanupOfflineInstances(null, 7, true, false);
        assertEquals(0, instances.findAll().size());
        // 事件连带删除
        assertEquals(0, events.count());
    }

    @Test
    void retentionSweeperPurgesStaleOfflineIncludingGraceful() {
        EngineRegistryProperties properties = new EngineRegistryProperties();
        properties.setHealthProbeEnabled(false);
        properties.setInstanceRetentionDays(30);
        EngineRegistryService sweeper = new EngineRegistryService(
                instances, events, properties, new ReachableProbe(false), clock);
        // 优雅停机（shuttingDown=true 心跳）→ OFFLINE/GRACEFUL_SHUTDOWN，超保留期也应被自动清理
        sweeper.ingest(offlineHeartbeat("h1", EngineInstance.REASON_SHUTDOWN), "10.0.0.1");
        clock.plusSeconds(31L * 24 * 3600);
        assertEquals(1, sweeper.purgeStaleOfflineInstances(clock.instant()));
        assertEquals(0, instances.findAll().size());
    }

    private void seed(String hostname, String status, String reason, int daysAgo) {
        seed(hostname, status, reason, daysAgo, "PYTHON_SAST");
    }

    private void seed(String hostname, String status, String reason, int daysAgo, String engineCode) {
        EngineHeartbeatPayload payload = new EngineHeartbeatPayload();
        payload.setEngineCode(engineCode);
        payload.setInstanceKey(hostname + ":18090");
        payload.setBootId("boot-" + hostname);
        payload.setHostname(hostname);
        payload.setPort(18090);
        payload.setEngineVersion("worker");
        payload.setContractVersion("worker-v1");
        payload.setAdvertisedUrl("http://" + hostname + ":18090");
        payload.setMaxConcurrency(2);
        payload.setActiveRuns(0);
        payload.setQueueDepth(0);
        payload.setShuttingDown(EngineInstance.REASON_SHUTDOWN.equals(reason));
        clock.set(Instant.parse("2026-11-10T08:00:00Z").minusSeconds(daysAgo * 24L * 3600L));
        service.ingest(payload, "10.0.0.1");
        if (!payload.isShuttingDown()) {
            EngineInstance row = instances.findByEngineCodeAndInstanceKey(engineCode, hostname + ":18090");
            row.setStatus(status);
            row.setOfflineReason(reason);
        }
        clock.set(Instant.parse("2026-11-10T08:00:00Z"));
    }

    private EngineHeartbeatPayload offlineHeartbeat(String hostname, String reason) {
        EngineHeartbeatPayload payload = new EngineHeartbeatPayload();
        payload.setEngineCode("PYTHON_SAST");
        payload.setInstanceKey(hostname + ":18090");
        payload.setBootId("boot-" + hostname);
        payload.setHostname(hostname);
        payload.setPort(18090);
        payload.setEngineVersion("worker");
        payload.setContractVersion("worker-v1");
        payload.setAdvertisedUrl("http://" + hostname + ":18090");
        payload.setMaxConcurrency(2);
        payload.setActiveRuns(0);
        payload.setQueueDepth(0);
        payload.setShuttingDown(EngineInstance.REASON_SHUTDOWN.equals(reason));
        return payload;
    }
}
