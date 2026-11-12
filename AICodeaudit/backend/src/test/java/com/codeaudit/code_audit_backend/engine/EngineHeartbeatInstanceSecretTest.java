package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstallCommand;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** ADR-8：安装命令接入实例的实例密钥绑定与心跳拒绝。 */
class EngineHeartbeatInstanceSecretTest {

    private InMemoryEngineInstanceStore instances;
    private InMemoryEngineInstanceEventStore events;
    private MutableClock clock;
    private EngineRegistryService service;
    private FakeInstallBinder binder;

    @BeforeEach
    void setUp() {
        instances = new InMemoryEngineInstanceStore();
        events = new InMemoryEngineInstanceEventStore();
        EngineRegistryProperties properties = new EngineRegistryProperties();
        properties.setHealthProbeEnabled(false);
        clock = new MutableClock(Instant.parse("2026-11-10T08:00:00Z"));
        binder = new FakeInstallBinder();
        service = new EngineRegistryService(instances, events, properties,
                new ReachableProbe(false), binder, clock);
    }

    @Test
    void firstHeartbeatBindsSucceededInstallCommand() {
        binder.matching = installCommand("host-x:18090", "secret-1");
        service.ingest(payload("host-x", 18090, "boot-1"), "10.0.0.1", null);

        EngineInstance row = instances.findAll().get(0);
        assertEquals(EngineInstance.PROVENANCE_INSTALL, row.getProvenance());
        assertEquals("secret-1", row.getInstallSecret());
        assertEquals(Boolean.TRUE, row.getArtifactAccessible());
    }

    @Test
    void boundInstanceWithoutSecretHeaderIsRejected() {
        binder.matching = installCommand("host-x:18090", "secret-1");
        service.ingest(payload("host-x", 18090, "boot-1"), "10.0.0.1", null);

        assertThrows(EngineRegistryService.HeartbeatRejectedException.class,
                () -> service.ingest(payload("host-x", 18090, "boot-1"), "10.0.0.1", null));
        // 伪造者携带错误密钥同样拒绝
        assertThrows(EngineRegistryService.HeartbeatRejectedException.class,
                () -> service.ingest(payload("host-x", 18090, "boot-1"), "10.0.0.1", "wrong"));
    }

    @Test
    void boundInstanceWithMatchingSecretIsAccepted() {
        binder.matching = installCommand("host-x:18090", "secret-1");
        service.ingest(payload("host-x", 18090, "boot-1"), "10.0.0.1", null);

        service.ingest(payload("host-x", 18090, "boot-1"), "10.0.0.1", "secret-1");
        EngineInstance row = instances.findAll().get(0);
        assertEquals(EngineInstance.STATUS_ONLINE, row.getStatus());
        assertTrue(row.getLastHeartbeatAt().isAfter(clock.instant().minusSeconds(5)));
    }

    @Test
    void staticInstanceWithoutBindingUnaffected() {
        binder.matching = null;
        service.ingest(payload("legacy-host", 18090, "boot-1"), "10.0.0.1", null);
        service.ingest(payload("legacy-host", 18090, "boot-1"), "10.0.0.1", null);
        EngineInstance row = instances.findAll().get(0);
        assertEquals(EngineInstance.PROVENANCE_STATIC, row.getProvenance());
        assertNotNull(row.getInstanceKey());
    }

    private EngineHeartbeatPayload payload(String hostname, int port, String bootId) {
        EngineHeartbeatPayload payload = new EngineHeartbeatPayload();
        payload.setEngineCode("PYTHON_SAST");
        payload.setInstanceKey(hostname + ":" + port);
        payload.setBootId(bootId);
        payload.setHostname(hostname);
        payload.setPort(port);
        payload.setEngineVersion("python-analysis-worker");
        payload.setContractVersion("worker-v1");
        payload.setAdvertisedUrl("http://" + hostname + ":" + port);
        payload.setMaxConcurrency(2);
        payload.setActiveRuns(0);
        payload.setQueueDepth(0);
        payload.setShuttingDown(false);
        return payload;
    }

    private EngineInstallCommand installCommand(String boundKey, String secret) {
        EngineInstallCommand command = new EngineInstallCommand();
        command.setToken("token-x");
        command.setEngineCode("PYTHON_SAST");
        command.setServerBaseUrl("http://backend:8082");
        command.setStatus(EngineInstallCommand.STATUS_SUCCEEDED);
        command.setInstanceSecret(secret);
        command.setExecutedHostname(boundKey.substring(0, boundKey.indexOf(':')));
        command.setExecutedPort(18090);
        command.setArtifactAccessible(Boolean.TRUE);
        return command;
    }

    private static final class FakeInstallBinder implements EngineRegistryService.EngineInstallBinder {

        EngineInstallCommand matching;

        @Override
        public EngineRegistryService.EngineInstallBinding bind(String engineCode, String instanceKey,
                                                               String hostname, Integer port) {
            if (matching == null) {
                return null;
            }
            matching.setBoundInstanceKey(instanceKey);
            return new EngineRegistryService.EngineInstallBinding(matching.getInstanceSecret(),
                    matching.getArtifactAccessible());
        }
    }
}
