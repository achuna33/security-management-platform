package com.codeaudit.code_audit_backend.component;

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
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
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
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.SbomDocument;
import com.codeaudit.common.event.AuditEvents;

class ScaCompletedDualPublisherTest {

    /** surefire 工作目录 = backend/，contracts 在仓库根。 */
    private static final Path CONTRACT_SCHEMA = Paths.get("..", "contracts", "events", "schema",
            "evt.sca.completed.schema.json");

    @SuppressWarnings("unchecked")
    private final ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
    private final RedisStreamEventBus eventBus = mock(RedisStreamEventBus.class);

    private EventBusProperties properties;
    private ScaCompletedDualPublisher publisher;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        publisher = new ScaCompletedDualPublisher(eventBusProvider, properties);
    }

    private SbomDocument document() {
        SbomDocument doc = new SbomDocument();
        doc.setId(77L);
        doc.setProjectId(3L);
        doc.setComponentCount(214);
        return doc;
    }

    private ComponentVulnerability vuln(String packageName, String version, String vulnId) {
        ProjectComponent component = new ProjectComponent();
        component.setPackageName(packageName);
        component.setVersion(version);
        ComponentVulnerability vuln = new ComponentVulnerability();
        vuln.setComponent(component);
        vuln.setVulnId(vulnId);
        return vuln;
    }

    @Test
    void shouldSkipWhenDisabled() {
        properties.setScaCompletedDualPublish(false);

        publisher.publishIfEnabled(document(), Collections.<ComponentVulnerability>emptyList());

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenEventBusAbsent() {
        properties.setScaCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(null);

        publisher.publishIfEnabled(document(), Collections.<ComponentVulnerability>emptyList());

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldSkipWhenDocumentMissing() {
        properties.setScaCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        publisher.publishIfEnabled(null, null);
        publisher.publishIfEnabled(new SbomDocument(), null);

        verify(eventBus, never()).publish(anyString(), any(Map.class), anyString());
    }

    @Test
    void shouldPublishWithGroupedComponentVulns() {
        properties.setScaCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        List<ComponentVulnerability> vulns = Arrays.asList(
                vuln("commons-text", "1.9", "GHSA-xxxx"),
                vuln("commons-text", "1.9", "CVE-2022-42889"), // 同组件分组、vulnId 追加
                vuln("commons-text", "1.9", "GHSA-xxxx"),        // 重复 vulnId 去重
                vuln("log4j-core", "2.14.1", "CVE-2021-44228"));

        publisher.publishIfEnabled(document(), vulns);

        @SuppressWarnings("rawtypes")
        ArgumentCaptor<Map> captor = ArgumentCaptor.forClass(Map.class);
        verify(eventBus).publish(eq(AuditEvents.SCA_COMPLETED), captor.capture(), eq("77"));
        Map<String, Object> payload = captor.getValue();
        assertEquals(77L, payload.get("sbomId"));
        assertEquals(3L, payload.get("projectId"));
        assertEquals(214, payload.get("componentCount"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> componentVulns = (List<Map<String, Object>>) payload.get("componentVulns");
        assertEquals(2, componentVulns.size());
        assertEquals("commons-text", componentVulns.get(0).get("component"));
        assertEquals(Arrays.asList("GHSA-xxxx", "CVE-2022-42889"), componentVulns.get(0).get("vulnIds"));
        assertEquals("log4j-core", componentVulns.get(1).get("component"));
    }

    @Test
    void producedPayloadShouldSatisfyEventContractSchema() throws IOException {
        Assumptions.assumeTrue(Files.isRegularFile(CONTRACT_SCHEMA), "contracts/events not available");
        JSONObject schema = JSON.parseObject(new String(Files.readAllBytes(CONTRACT_SCHEMA),
                StandardCharsets.UTF_8));

        Map<String, Object> payload = ScaCompletedDualPublisher.buildPayload(document(),
                Collections.singletonList(vuln("commons-text", "1.9", "GHSA-xxxx")));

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
        assertTrue(payload.get("sbomId") instanceof Number, "sbomId must be integer");
        assertTrue(payload.get("componentVulns") instanceof List, "componentVulns must be array");
    }

    @Test
    void shouldSwallowPublishFailure() {
        properties.setScaCompletedDualPublish(true);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(eventBus.publish(anyString(), any(Map.class), anyString()))
                .thenThrow(new IllegalStateException("redis down"));

        assertDoesNotThrow(() -> publisher.publishIfEnabled(document(), null));
    }
}
