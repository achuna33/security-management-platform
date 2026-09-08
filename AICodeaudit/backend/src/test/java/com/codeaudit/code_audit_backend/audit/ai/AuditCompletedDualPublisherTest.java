package com.codeaudit.code_audit_backend.audit.ai;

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

class AuditCompletedDualPublisherTest {

    /** surefire 工作目录 = backend/，contracts 在仓库根。 */
    private static final Path CONTRACT_SCHEMA = Paths.get("..", "contracts", "events", "schema",
            "evt.audit.completed.schema.json");

    @SuppressWarnings("unchecked")
    private final ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
    private final RedisStreamEventBus eventBus = mock(RedisStreamEventBus.class);

    private EventBusProperties properties;
    private AuditCompletedDualPublisher publisher;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        publisher = new AuditCompletedDualPublisher(eventBusProvider, properties);
    }

    @Test
    void shouldSkipWhenDisabled() {
        properties.setAuditCompletedDualPublish(false);

        publisher.publishIfEnabled(3201L, () -> 5001L, AiAuditAnswerParser.CONCLUSION_VULNERABLE);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenEventBusAbsent() {
        properties.setAuditCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(null);

        publisher.publishIfEnabled(3201L, () -> 5001L, AiAuditAnswerParser.CONCLUSION_VULNERABLE);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenFindingNotLinked() {
        properties.setAuditCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        publisher.publishIfEnabled(3201L, () -> null, AiAuditAnswerParser.CONCLUSION_VULNERABLE);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldPublishWithContractPayload() {
        properties.setAuditCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        publisher.publishIfEnabled(3201L, () -> 5001L, AiAuditAnswerParser.CONCLUSION_VULNERABLE);

        @SuppressWarnings("rawtypes")
        ArgumentCaptor<Map> captor = ArgumentCaptor.forClass(Map.class);
        verify(eventBus).publish(eq(AuditEvents.AUDIT_COMPLETED), captor.capture(), eq("5001"));
        Map<String, Object> payload = captor.getValue();
        assertEquals(5001L, payload.get("findingId"));
        assertEquals(Boolean.TRUE, payload.get("isVulnerable"));
        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE, payload.get("verdict"));
        assertEquals("hit-defects:3201", payload.get("auditRef"));
    }

    @Test
    void shouldMapNonVulnerableAndNeedsReviewToFalse() {
        assertFalse((Boolean) AuditCompletedDualPublisher
                .buildPayload(1L, 2L, AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE).get("isVulnerable"));
        assertFalse((Boolean) AuditCompletedDualPublisher
                .buildPayload(1L, 2L, AiAuditAnswerParser.CONCLUSION_NEEDS_REVIEW).get("isVulnerable"));
        assertTrue((Boolean) AuditCompletedDualPublisher
                .buildPayload(1L, 2L, AiAuditAnswerParser.CONCLUSION_VULNERABLE).get("isVulnerable"));
    }

    @Test
    void producedPayloadShouldSatisfyEventContractSchema() throws IOException {
        Assumptions.assumeTrue(Files.isRegularFile(CONTRACT_SCHEMA), "contracts/events not available");
        JSONObject schema = JSON.parseObject(new String(Files.readAllBytes(CONTRACT_SCHEMA),
                StandardCharsets.UTF_8));

        Map<String, Object> payload = AuditCompletedDualPublisher.buildPayload(3201L, 5001L,
                AiAuditAnswerParser.CONCLUSION_VULNERABLE);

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
        // 类型对拍：findingId=integer，isVulnerable=boolean，verdict/auditRef=string
        assertTrue(payload.get("findingId") instanceof Number, "findingId must be integer");
        assertTrue(payload.get("isVulnerable") instanceof Boolean, "isVulnerable must be boolean");
        assertTrue(payload.get("verdict") instanceof String, "verdict must be string");
        assertTrue(payload.get("auditRef") instanceof String, "auditRef must be string");
    }

    @Test
    void shouldSwallowResolverAndPublishFailures() {
        properties.setAuditCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        // findingId 解析抛异常 → 吞掉
        assertDoesNotThrow(() -> publisher.publishIfEnabled(3201L,
                () -> {
                    throw new IllegalStateException("lookup failed");
                }, AiAuditAnswerParser.CONCLUSION_VULNERABLE));

        // publish 抛异常 → 吞掉
        when(eventBus.publish(anyString(), any(Map.class), anyString()))
                .thenThrow(new IllegalStateException("redis down"));
        assertDoesNotThrow(() -> publisher.publishIfEnabled(3201L, () -> 5001L,
                AiAuditAnswerParser.CONCLUSION_VULNERABLE));
    }
}
