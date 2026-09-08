package com.codeaudit.code_audit_backend.scan;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.common.event.AuditEvents;

class ArtifactStoredDualPublisherTest {

    /** surefire 工作目录 = backend/，contracts 在仓库根。 */
    private static final Path CONTRACT_SCHEMA = Paths.get("..", "contracts", "events", "schema",
            "evt.artifact.stored.schema.json");

    private static final String SHA256 =
            "3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a";

    @SuppressWarnings("unchecked")
    private final ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
    private final RedisStreamEventBus eventBus = mock(RedisStreamEventBus.class);

    private EventBusProperties properties;
    private ArtifactStoredDualPublisher publisher;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        publisher = new ArtifactStoredDualPublisher(eventBusProvider, properties);
    }

    @Test
    void shouldSkipWhenDisabled() {
        properties.setArtifactStoredDualPublish(false);

        publisher.publishIfEnabled(3L, "uuid-1.jar", SHA256, 1024L, "app.jar");

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenEventBusAbsent() {
        properties.setArtifactStoredDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(null);

        publisher.publishIfEnabled(3L, "uuid-1.jar", SHA256, 1024L, "app.jar");

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenRequiredFieldsMissing() {
        properties.setArtifactStoredDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        publisher.publishIfEnabled(3L, null, SHA256, 1024L, "app.jar");
        publisher.publishIfEnabled(3L, "uuid-1.jar", " ", 1024L, "app.jar");

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldPublishWithContractPayload() {
        properties.setArtifactStoredDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        publisher.publishIfEnabled(3L, "uuid-1.jar", SHA256, 10485760L, "app.jar");

        @SuppressWarnings("rawtypes")
        ArgumentCaptor<Map> captor = ArgumentCaptor.forClass(Map.class);
        verify(eventBus).publish(eq(AuditEvents.ARTIFACT_STORED), captor.capture(), eq("3"));
        Map<String, Object> payload = captor.getValue();
        assertEquals("local:uuid-1.jar", payload.get("artifactUri"));
        assertEquals(SHA256, payload.get("sha256"));
        assertEquals(10485760L, payload.get("size"));
        assertEquals(3L, payload.get("projectId"));
        assertEquals("app.jar", payload.get("originalFilename"));
    }

    @Test
    void shouldOmitOptionalFieldsWhenAbsent() {
        Map<String, Object> payload = ArtifactStoredDualPublisher.buildPayload(
                null, "uuid-1.jar", SHA256, 0L, null);

        assertFalse(payload.containsKey("projectId"));
        assertFalse(payload.containsKey("originalFilename"));
        assertEquals(0L, payload.get("size"));
    }

    @Test
    void producedPayloadShouldSatisfyEventContractSchema() throws IOException {
        Assumptions.assumeTrue(Files.isRegularFile(CONTRACT_SCHEMA), "contracts/events not available");
        JSONObject schema = JSON.parseObject(new String(Files.readAllBytes(CONTRACT_SCHEMA),
                StandardCharsets.UTF_8));

        Map<String, Object> payload = ArtifactStoredDualPublisher.buildPayload(
                3L, "uuid-1.jar", SHA256, 10485760L, "app.jar");

        // required 字段全部存在
        for (Object required : schema.getJSONArray("required")) {
            assertTrue(payload.containsKey(String.valueOf(required)),
                    "payload missing required field '" + required + "'");
        }
        // 产出字段必须是 schema properties 已声明的
        JSONObject propertiesNode = schema.getJSONObject("properties");
        for (String key : payload.keySet()) {
            assertTrue(propertiesNode.containsKey(key),
                    "payload field '" + key + "' not declared in contract schema");
        }
        // 类型对拍
        assertTrue(payload.get("artifactUri") instanceof String, "artifactUri must be string");
        assertTrue(payload.get("sha256") instanceof String, "sha256 must be string");
        assertTrue(String.valueOf(payload.get("sha256")).matches("^[0-9a-fA-F]{64}$"),
                "sha256 must match contract pattern");
        assertTrue(payload.get("size") instanceof Number, "size must be integer");
        assertTrue(payload.get("projectId") instanceof Number, "projectId must be integer");
    }

    @Test
    void shouldSwallowPublishFailure() {
        properties.setArtifactStoredDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(eventBus.publish(anyString(), any(Map.class), anyString()))
                .thenThrow(new IllegalStateException("redis down"));

        assertDoesNotThrow(() -> publisher.publishIfEnabled(3L, "uuid-1.jar", SHA256, 1L, "app.jar"));
    }
}
