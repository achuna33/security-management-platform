package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.engine.install.EngineInstallSupport;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.model.EngineInstanceEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EngineRegistryServiceTest {

    private InMemoryEngineInstanceStore instances;
    private InMemoryEngineInstanceEventStore events;
    private EngineRegistryProperties properties;
    private MutableClock clock;
    private ReachableProbe probe;
    private EngineRegistryService service;

    @BeforeEach
    void setUp() {
        instances = new InMemoryEngineInstanceStore();
        events = new InMemoryEngineInstanceEventStore();
        properties = new EngineRegistryProperties();
        properties.setOfflineThresholdSeconds(45);
        properties.setHealthProbeEnabled(true);
        clock = new MutableClock(Instant.parse("2026-09-18T01:00:00Z"));
        probe = new ReachableProbe(false);
        service = new EngineRegistryService(instances, events, properties, probe, clock);
    }

    @Test
    void timeoutMarksOfflineHeartbeatTimeout() {
        service.ingest(payload("boot-1", false), "10.0.0.1");
        clock.plusSeconds(46);
        int marked = service.sweepOffline(clock.instant());
        assertEquals(1, marked);
        EngineInstance row = instances.findAll().get(0);
        assertEquals(EngineInstance.STATUS_OFFLINE, row.getStatus());
        assertEquals(EngineInstance.REASON_TIMEOUT, row.getOfflineReason());
        assertEquals(2L, events.count());
        assertEquals(EngineInstanceEvent.OFFLINE, events.findRecent(null, 10).get(0).getEventType());
    }

    @Test
    void healthProbeReachableKeepsOnline() {
        service.ingest(payload("boot-1", false), "10.0.0.1");
        probe.setReachable(true);
        clock.plusSeconds(46);
        assertEquals(0, service.sweepOffline(clock.instant()));
        assertEquals(EngineInstance.STATUS_ONLINE, instances.findAll().get(0).getStatus());
        assertEquals(1L, events.count());
    }

    @Test
    void shuttingDownMarksGracefulShutdownImmediately() {
        service.ingest(payload("boot-1", false), "10.0.0.1");
        service.ingest(payload("boot-1", true), "10.0.0.1");
        EngineInstance row = instances.findAll().get(0);
        assertEquals(EngineInstance.STATUS_OFFLINE, row.getStatus());
        assertEquals(EngineInstance.REASON_SHUTDOWN, row.getOfflineReason());
        List<EngineInstanceEvent> all = events.findRecent(null, 20);
        assertEquals(2, all.size());
        assertEquals(EngineInstanceEvent.SHUTDOWN, all.get(0).getEventType());
    }

    @Test
    void bootIdChangeRecordsRestarted() {
        service.ingest(payload("boot-1", false), "10.0.0.1");
        service.ingest(payload("boot-2", false), "10.0.0.1");
        List<EngineInstanceEvent> all = events.findRecent(null, 20);
        assertEquals(2, all.size());
        assertEquals(EngineInstanceEvent.RESTARTED, all.get(0).getEventType());
        assertEquals("boot-2", instances.findAll().get(0).getBootId());
    }

    @Test
    void resumeRecordsResumed() {
        service.ingest(payload("boot-1", false), "10.0.0.1");
        clock.plusSeconds(46);
        service.sweepOffline(clock.instant());
        service.ingest(payload("boot-1", false), "10.0.0.1");
        EngineInstance row = instances.findAll().get(0);
        assertEquals(EngineInstance.STATUS_ONLINE, row.getStatus());
        assertNull(row.getOfflineReason());
        boolean resumed = false;
        for (EngineInstanceEvent event : events.findRecent(null, 20)) {
            if (EngineInstanceEvent.RESUMED.equals(event.getEventType())) {
                resumed = true;
            }
        }
        assertTrue(resumed);
    }

    @Test
    void repeatedHeartbeatsWithoutTransitionAddZeroEvents() {
        service.ingest(payload("boot-1", false), "10.0.0.1");
        long afterFirst = events.count();
        for (int i = 0; i < 20; i++) {
            clock.plusSeconds(15);
            service.ingest(payload("boot-1", false), "10.0.0.1");
        }
        assertEquals(afterFirst, events.count());
        assertEquals(1, instances.findAll().size());
    }

    @Test
    void concurrentSweeperDoesNotDoubleWriteTimeoutEvent() throws Exception {
        service.ingest(payload("boot-1", false), "10.0.0.1");
        clock.plusSeconds(46);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        List<Callable<Integer>> tasks = new ArrayList<Callable<Integer>>();
        tasks.add(new Callable<Integer>() {
            @Override
            public Integer call() {
                return Integer.valueOf(service.sweepOffline(clock.instant()));
            }
        });
        tasks.add(new Callable<Integer>() {
            @Override
            public Integer call() {
                return Integer.valueOf(service.sweepOffline(clock.instant()));
            }
        });
        List<Future<Integer>> futures = pool.invokeAll(tasks);
        int totalMarked = 0;
        for (Future<Integer> future : futures) {
            totalMarked += future.get().intValue();
        }
        pool.shutdown();
        assertEquals(1, totalMarked);
        int offlineEvents = 0;
        for (EngineInstanceEvent event : events.findRecent(null, 20)) {
            if (EngineInstanceEvent.OFFLINE.equals(event.getEventType())) {
                offlineEvents++;
            }
        }
        assertEquals(1, offlineEvents);
    }

    @Test
    void heartbeatMetaHealthStatsPersistedAndExposed() {
        // 心跳通道健康统计（存活监控盲区修复）：worker 随 meta 上报的
        // hbFailsStreak/hbFailsTotal/hbLastOkEpochMs 必须落库并在 engines 视图透出
        EngineHeartbeatPayload first = payload("boot-1", false);
        first.setMeta(mapOf("hbFailsStreak", Integer.valueOf(0), "hbFailsTotal", Integer.valueOf(0),
                "hbLastOkEpochMs", Integer.valueOf(0)));
        service.ingest(first, "10.0.0.1");
        EngineHeartbeatPayload flaky = payload("boot-1", false);
        flaky.setMeta(mapOf("hbFailsStreak", Integer.valueOf(0), "hbFailsTotal", Integer.valueOf(37),
                "hbLastOkEpochMs", Long.valueOf(1774646400000L)));
        clock.plusSeconds(15);
        service.ingest(flaky, "10.0.0.1");

        Map<String, Object> view = service.queryEngines();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> groups = (List<Map<String, Object>>) view.get("groups");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> instances = (List<Map<String, Object>>) groups.get(0).get("instances");
        @SuppressWarnings("unchecked")
        Map<String, Object> meta = (Map<String, Object>) instances.get(0).get("meta");
        assertNotNull(meta, "meta 必须透出");
        assertEquals(Integer.valueOf(37), ((Number) meta.get("hbFailsTotal")).intValue());
        assertEquals(Long.valueOf(1774646400000L), ((Number) meta.get("hbLastOkEpochMs")).longValue());
    }

    @Test
    void everyInstallableEngineHasDisplayName() {
        // 回归：后接入的 CPP_SAST 曾漏登记展示名，「扫描引擎」Tab 显示裸代码。
        // 展示名必须覆盖全部可安装引擎，且与安装页（EngineInstallSupport.Spec）同名。
        for (EngineInstallSupport.Spec spec : EngineInstallSupport.specs().values()) {
            EngineHeartbeatPayload heartbeat = payload("boot-1", false);
            heartbeat.setEngineCode(spec.getEngineCode());
            service.ingest(heartbeat, "10.0.0.1");
        }

        Map<String, Object> view = service.queryEngines();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> groups = (List<Map<String, Object>>) view.get("groups");
        Map<String, String> namesByCode = new java.util.LinkedHashMap<String, String>();
        for (Map<String, Object> group : groups) {
            namesByCode.put((String) group.get("engineCode"), (String) group.get("engineName"));
        }
        assertEquals(EngineInstallSupport.specs().size(), namesByCode.size());
        for (EngineInstallSupport.Spec spec : EngineInstallSupport.specs().values()) {
            assertEquals(spec.getEngineName(), namesByCode.get(spec.getEngineCode()),
                    "引擎展示名缺失或与安装页不一致: " + spec.getEngineCode());
        }
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        Map<String, Object> map = new java.util.LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            map.put(String.valueOf(pairs[i]), pairs[i + 1]);
        }
        return map;
    }

    private static EngineHeartbeatPayload payload(String bootId, boolean shuttingDown) {
        EngineHeartbeatPayload payload = new EngineHeartbeatPayload();
        payload.setEngineCode("JAVA_DEEP");
        payload.setInstanceKey("java-analysis-worker:18083");
        payload.setBootId(bootId);
        payload.setHostname("java-analysis-worker");
        payload.setPort(Integer.valueOf(18083));
        payload.setAdvertisedUrl("http://java-analysis-worker:18083");
        payload.setEngineVersion("1.4.0");
        payload.setContractVersion("worker-v1");
        payload.setMaxConcurrency(Integer.valueOf(2));
        payload.setActiveRuns(Integer.valueOf(0));
        payload.setQueueDepth(Integer.valueOf(0));
        payload.setShuttingDown(shuttingDown);
        return payload;
    }
}
