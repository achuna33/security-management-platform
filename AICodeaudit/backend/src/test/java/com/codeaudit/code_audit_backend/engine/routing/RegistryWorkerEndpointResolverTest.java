package com.codeaudit.code_audit_backend.engine.routing;

import com.codeaudit.code_audit_backend.engine.EngineRegistryProperties;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** 注册表路由选择器：信任过滤（ADR-8）/ 最小负载 / 引脚粘性 / 回落静态。 */
class RegistryWorkerEndpointResolverTest {

    private static final String STATIC = "http://python-analysis-worker:18090";

    private List<EngineInstance> rows;
    private EngineRoutingProperties routing;
    private EngineRegistryProperties registry;
    private MutableTestClock clock;
    private RegistryWorkerEndpointResolver resolver;

    @BeforeEach
    void setUp() {
        rows = new ArrayList<EngineInstance>();
        routing = new EngineRoutingProperties();
        registry = new EngineRegistryProperties();
        registry.setOfflineThresholdSeconds(45);
        registry.setSweepIntervalSeconds(30);
        clock = new MutableTestClock(Instant.parse("2026-11-10T08:00:00Z"));
        resolver = new RegistryWorkerEndpointResolver(new ListStore(), routing, registry, clock);
    }

    @Test
    void staticModeReturnsStaticEndpointUntouched() {
        routing.setModes("");
        assertEquals(STATIC, resolver.resolve("PYTHON_SAST", STATIC));
    }

    @Test
    void registryModeWithoutInstancesFallsBackToStatic() {
        routing.setModes("PYTHON_SAST=registry");
        assertEquals(STATIC, resolver.resolve("PYTHON_SAST", STATIC));
    }

    @Test
    void registryModeIgnoresStaticProvenanceAndOfflineInstances() {
        routing.setModes("PYTHON_SAST=registry");
        rows.add(instance("h1", "http://h1:18090", EngineInstance.PROVENANCE_STATIC, true,
                EngineInstance.STATUS_ONLINE, 0, 2, 0));
        rows.add(instance("h2", "http://h2:18090", EngineInstance.PROVENANCE_INSTALL, true,
                EngineInstance.STATUS_OFFLINE, 0, 2, 0));
        assertEquals(STATIC, resolver.resolve("PYTHON_SAST", STATIC));
    }

    @Test
    void registryModeIgnoresInstanceWithoutArtifactAccess() {
        routing.setModes("PYTHON_SAST=registry");
        rows.add(instance("h3", "http://h3:18090", EngineInstance.PROVENANCE_INSTALL, false,
                EngineInstance.STATUS_ONLINE, 0, 2, 0));
        assertEquals(STATIC, resolver.resolve("PYTHON_SAST", STATIC));
    }

    @Test
    void registryModeIgnoresStaleHeartbeat() {
        routing.setModes("PYTHON_SAST=registry");
        EngineInstance stale = instance("h4", "http://h4:18090", EngineInstance.PROVENANCE_INSTALL,
                true, EngineInstance.STATUS_ONLINE, 0, 2, 0);
        stale.setLastHeartbeatAt(clock.instant().minusSeconds(600));
        rows.add(stale);
        assertEquals(STATIC, resolver.resolve("PYTHON_SAST", STATIC));
    }

    @Test
    void picksLeastLoadedInstanceAndSticksToPin() {
        routing.setModes("PYTHON_SAST=registry");
        rows.add(instance("busy", "http://busy:18090", EngineInstance.PROVENANCE_INSTALL, true,
                EngineInstance.STATUS_ONLINE, 2, 2, 5));
        rows.add(instance("idle", "http://idle:18090", EngineInstance.PROVENANCE_INSTALL, true,
                EngineInstance.STATUS_ONLINE, 0, 2, 0));
        assertEquals("http://idle:18090", resolver.resolve("PYTHON_SAST", STATIC));
        // 心跳更新后 idle 变忙：仍应粘住引脚（同 run 提交+轮询必须同实例）
        for (EngineInstance row : rows) {
            if ("idle".equals(row.getHostname())) {
                row.setActiveRuns(2);
                row.setQueueDepth(9);
            }
        }
        assertEquals("http://idle:18090", resolver.resolve("PYTHON_SAST", STATIC));
    }

    @Test
    void pinDropsWhenInstanceGoesOffline() {
        routing.setModes("PYTHON_SAST=registry");
        EngineInstance pinned = instance("a", "http://a:18090", EngineInstance.PROVENANCE_INSTALL,
                true, EngineInstance.STATUS_ONLINE, 0, 2, 0);
        EngineInstance standby = instance("b", "http://b:18090", EngineInstance.PROVENANCE_INSTALL,
                true, EngineInstance.STATUS_ONLINE, 1, 2, 0);
        rows.add(pinned);
        rows.add(standby);
        assertEquals("http://a:18090", resolver.resolve("PYTHON_SAST", STATIC));
        pinned.setStatus(EngineInstance.STATUS_OFFLINE);
        assertEquals("http://b:18090", resolver.resolve("PYTHON_SAST", STATIC));
    }

    private EngineInstance instance(String hostname, String url, String provenance,
                                    boolean artifactAccessible, String status,
                                    int activeRuns, int maxConcurrency, int queueDepth) {
        EngineInstance row = new EngineInstance();
        row.setEngineCode("PYTHON_SAST");
        row.setInstanceKey(hostname + ":18090");
        row.setHostname(hostname);
        row.setPort(18090);
        row.setAdvertisedUrl(url);
        row.setProvenance(provenance);
        row.setArtifactAccessible(artifactAccessible);
        row.setStatus(status);
        row.setActiveRuns(activeRuns);
        row.setMaxConcurrency(maxConcurrency);
        row.setQueueDepth(queueDepth);
        row.setLastHeartbeatAt(clock.instant());
        return row;
    }

    private final class ListStore implements com.codeaudit.code_audit_backend.engine.EngineInstanceStore {

        @Override
        public EngineInstance findByEngineCodeAndInstanceKey(String engineCode, String instanceKey) {
            for (EngineInstance row : rows) {
                if (row.getEngineCode().equals(engineCode) && row.getInstanceKey().equals(instanceKey)) {
                    return row;
                }
            }
            return null;
        }

        @Override
        public EngineInstance save(EngineInstance instance) {
            return instance;
        }

        @Override
        public void delete(EngineInstance instance) {
            rows.remove(instance);
        }

        @Override
        public List<EngineInstance> findAll() {
            return new ArrayList<EngineInstance>(rows);
        }

        @Override
        public List<EngineInstance> findOnlineWithHeartbeatBefore(java.time.Instant cutoff) {
            return new ArrayList<EngineInstance>();
        }

        @Override
        public int markOfflineIfStillOnlineAndStale(Long id, java.time.Instant cutoff,
                                                    String reason, java.time.Instant now) {
            return 0;
        }
    }

    static final class MutableTestClock extends Clock {
        private Instant now;

        MutableTestClock(Instant start) {
            this.now = start;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
