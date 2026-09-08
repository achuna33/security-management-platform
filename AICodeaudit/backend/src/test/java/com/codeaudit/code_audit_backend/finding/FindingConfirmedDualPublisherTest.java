package com.codeaudit.code_audit_backend.finding;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.common.event.AuditEvents;

class FindingConfirmedDualPublisherTest {

    /** surefire 工作目录 = backend/，contracts 在仓库根。 */
    private static final Path CONTRACT_SCHEMA = Paths.get("..", "contracts", "events", "schema",
            "evt.finding.confirmed.schema.json");

    @SuppressWarnings("unchecked")
    private final ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
    private final RedisStreamEventBus eventBus = mock(RedisStreamEventBus.class);
    private final ProjectFindingRepository findingRepository = mock(ProjectFindingRepository.class);
    @SuppressWarnings("unchecked")
    private final ObjectProvider<VulnOpsFindingSyncService> syncServiceProvider = mock(ObjectProvider.class);
    private final VulnOpsFindingSyncService syncService = mock(VulnOpsFindingSyncService.class);

    private EventBusProperties properties;
    private FindingConfirmedDualPublisher publisher;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        publisher = new FindingConfirmedDualPublisher(eventBusProvider, properties,
                findingRepository, syncServiceProvider);
    }

    private ProjectFinding confirmedFinding() {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(5001L);
        finding.setSeverity("HIGH");
        finding.setStatus(FindingStatus.CONFIRMED.getValue());
        return finding;
    }

    @Test
    void shouldSkipWhenDisabled() {
        properties.setFindingConfirmedDualPublish(false);

        publisher.publishIfConfirmed(5001L, "open", "confirmed");

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenNewStatusNotConfirmed() {
        properties.setFindingConfirmedDualPublish(true);

        publisher.publishIfConfirmed(5001L, "open", "false_positive");

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenAlreadyConfirmed() {
        properties.setFindingConfirmedDualPublish(true);

        publisher.publishIfConfirmed(5001L, "confirmed", "confirmed");

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenEventBusAbsent() {
        properties.setFindingConfirmedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(null);

        publisher.publishIfConfirmed(5001L, "open", "confirmed");

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldPublishWithContractPayload() {
        properties.setFindingConfirmedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        ProjectFinding finding = confirmedFinding();
        when(findingRepository.findById(5001L)).thenReturn(Optional.of(finding));
        when(syncServiceProvider.getIfAvailable()).thenReturn(syncService);
        when(syncService.computeUpsertPayloadHash(finding)).thenReturn("9c8e7d6f5a4b3c2d1e0f");

        publisher.publishIfConfirmed(5001L, "open", "confirmed");

        @SuppressWarnings("rawtypes")
        ArgumentCaptor<Map> captor = ArgumentCaptor.forClass(Map.class);
        verify(eventBus).publish(eq(AuditEvents.FINDING_CONFIRMED), captor.capture(), eq("5001"));
        Map<String, Object> payload = captor.getValue();
        assertEquals(5001L, payload.get("findingId"));
        assertEquals("9c8e7d6f5a4b3c2d1e0f", payload.get("upsertPayloadHash"));
        assertEquals("HIGH", payload.get("severity"));
    }

    @Test
    void producedPayloadShouldSatisfyEventContractSchema() throws IOException {
        Assumptions.assumeTrue(Files.isRegularFile(CONTRACT_SCHEMA), "contracts/events not available");
        JSONObject schema = JSON.parseObject(new String(Files.readAllBytes(CONTRACT_SCHEMA),
                StandardCharsets.UTF_8));

        ProjectFinding finding = confirmedFinding();
        Map<String, Object> payload = FindingConfirmedDualPublisher.buildPayload(finding, "abcdef0123456789");

        // required 字段全部存在
        for (Object required : schema.getJSONArray("required")) {
            assertTrue(payload.containsKey(String.valueOf(required)),
                    "payload missing required field '" + required + "'");
        }
        // 产出字段必须是 schema properties 已声明的（additionalProperties 允许的漂移由契约演进治理，
        // 生产侧不允许擅自加未声明字段）
        JSONObject propertiesNode = schema.getJSONObject("properties");
        for (String key : payload.keySet()) {
            assertTrue(propertiesNode.containsKey(key),
                    "payload field '" + key + "' not declared in contract schema");
        }
        // 类型对拍：findingId=integer，upsertPayloadHash/severity=string
        assertTrue(payload.get("findingId") instanceof Number, "findingId must be integer");
        assertTrue(payload.get("upsertPayloadHash") instanceof String, "upsertPayloadHash must be string");
        assertTrue(payload.get("severity") instanceof String, "severity must be string");
    }

    @Test
    void shouldSwallowFailure() {
        properties.setFindingConfirmedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(findingRepository.findById(5001L)).thenThrow(new IllegalStateException("db down"));

        assertDoesNotThrow(() -> publisher.publishIfConfirmed(5001L, "open", "confirmed"));
    }
}
