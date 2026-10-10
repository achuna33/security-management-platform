package com.codeaudit.code_audit_backend.alert;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.webhook.WebhookDispatcher;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class AlertWebhookNotifierTest {

    private WebhookDispatcher dispatcher;
    private AlertWebhookNotifier notifier;

    @BeforeEach
    void setUp() {
        dispatcher = mock(WebhookDispatcher.class);
        notifier = new AlertWebhookNotifier(dispatcher, new ObjectMapper());
    }

    private AlertRecord record() {
        AlertRecord record = new AlertRecord();
        record.setId(123L);
        record.setRuleKey(AlertRecord.RULE_ENGINE_QUEUE_DEPTH);
        record.setDedupKey(AlertRecord.RULE_ENGINE_QUEUE_DEPTH + ":JAVA_DEEP:worker-1");
        record.setSeverity(AlertRecord.SEVERITY_WARNING);
        record.setStatus(AlertRecord.STATUS_FIRING);
        record.setDimensionJson("{\"engineCode\":\"JAVA_DEEP\",\"instanceKey\":\"worker-1\"}");
        record.setFirstTriggeredAt(Instant.parse("2026-10-10T08:19:00Z"));
        record.setResolvedAt(Instant.parse("2026-10-10T08:41:00Z"));
        return record;
    }

    @Test
    @SuppressWarnings("unchecked")
    void triggeredEventCarriesContractFields() {
        AlertSignal signal = new AlertSignal(AlertRecord.RULE_ENGINE_QUEUE_DEPTH,
                AlertRecord.RULE_ENGINE_QUEUE_DEPTH + ":JAVA_DEEP:worker-1", true, AlertRecord.SEVERITY_WARNING)
                .dimension("engineCode", "JAVA_DEEP")
                .dimension("instanceKey", "worker-1")
                .metric("name", "queueDepth")
                .metric("value", Integer.valueOf(52))
                .metric("threshold", Integer.valueOf(48))
                .metric("sustainedMinutes", Long.valueOf(11))
                .summary("队列深度 52 持续 11 分钟");

        notifier.notifyTriggered(record(), signal, false);

        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(dispatcher).dispatchEvent(eq(AlertWebhookNotifier.EVENT_ALERT_TRIGGERED), isNull(), captor.capture());
        Map<String, Object> data = captor.getValue();
        assertEquals(123L, data.get("alertId"));
        assertEquals(AlertRecord.RULE_ENGINE_QUEUE_DEPTH, data.get("ruleKey"));
        assertEquals(AlertRecord.SEVERITY_WARNING, data.get("severity"));
        assertEquals("JAVA_DEEP", ((Map<String, Object>) data.get("dimension")).get("engineCode"));
        assertEquals(52, ((Map<String, Object>) data.get("metric")).get("value"));
        assertEquals(Boolean.FALSE, data.get("repeat"));
        assertEquals("/system-monitor", data.get("dashboardUrl"));
        assertTrue(String.valueOf(data.get("firstTriggeredAt")).startsWith("2026-10-10T08:19"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void resolvedEventCarriesLastedMinutes() {
        AlertSignal signal = new AlertSignal(AlertRecord.RULE_ENGINE_QUEUE_DEPTH,
                AlertRecord.RULE_ENGINE_QUEUE_DEPTH + ":JAVA_DEEP:worker-1", true, AlertRecord.SEVERITY_WARNING);

        notifier.notifyResolved(record(), signal);

        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(dispatcher).dispatchEvent(eq(AlertWebhookNotifier.EVENT_ALERT_RESOLVED), isNull(), captor.capture());
        Map<String, Object> data = captor.getValue();
        assertEquals(Long.valueOf(22L), data.get("lastedMinutes"));
        assertTrue(String.valueOf(data.get("resolvedAt")).startsWith("2026-10-10T08:41"));
    }
}
