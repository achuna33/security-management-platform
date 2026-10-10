package com.codeaudit.code_audit_backend.alert;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.webhook.WebhookDispatcher;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 告警外发：复用 WebhookDispatcher（HMAC 签名 + Delivery 落库），
 * 事件类型 ops.alert.triggered / ops.alert.resolved 由系统级端点（/api/webhooks, scope=system）订阅。
 */
@Component
public class AlertWebhookNotifier {

    public static final String EVENT_ALERT_TRIGGERED = "ops.alert.triggered";
    public static final String EVENT_ALERT_RESOLVED = "ops.alert.resolved";

    private static final Logger log = LoggerFactory.getLogger(AlertWebhookNotifier.class);
    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_OFFSET_DATE_TIME;

    private final WebhookDispatcher dispatcher;
    private final ObjectMapper objectMapper;

    public AlertWebhookNotifier(WebhookDispatcher dispatcher, ObjectMapper objectMapper) {
        this.dispatcher = dispatcher;
        this.objectMapper = objectMapper;
    }

    public void notifyTriggered(AlertRecord record, AlertSignal signal, boolean repeat) {
        Map<String, Object> data = baseData(record, signal);
        data.put("repeat", Boolean.valueOf(repeat));
        dispatcher.dispatchEvent(EVENT_ALERT_TRIGGERED, null, data);
        log.info("alert webhook dispatched type={} dedupKey={} repeat={}",
                EVENT_ALERT_TRIGGERED, record.getDedupKey(), repeat);
    }

    public void notifyResolved(AlertRecord record, AlertSignal lastSignal) {
        Map<String, Object> data = baseData(record, lastSignal);
        data.put("resolvedAt", formatTime(record.getResolvedAt()));
        data.put("lastedMinutes", lastedMinutes(record));
        dispatcher.dispatchEvent(EVENT_ALERT_RESOLVED, null, data);
        log.info("alert webhook dispatched type={} dedupKey={}", EVENT_ALERT_RESOLVED, record.getDedupKey());
    }

    private Map<String, Object> baseData(AlertRecord record, AlertSignal signal) {
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("alertId", record.getId());
        data.put("ruleKey", record.getRuleKey());
        data.put("severity", record.getSeverity());
        data.put("dimension", fromJson(record.getDimensionJson(), signal.getDimension()));
        data.put("metric", signal.getMetric());
        data.put("windowSummary", fromJson(record.getWindowSummaryJson(), signal.getWindowSummary()));
        if (signal.getSummaryText() != null) {
            data.put("summary", signal.getSummaryText());
        }
        data.put("firstTriggeredAt", formatTime(record.getFirstTriggeredAt()));
        data.put("dashboardUrl", "/system-monitor");
        return data;
    }

    private Map<String, Object> fromJson(String json, Map<String, Object> fallback) {
        if (json == null || json.isEmpty()) {
            return fallback;
        }
        try {
            return objectMapper.readValue(json, new TypeReference<Map<String, Object>>() {
            });
        } catch (Exception e) {
            return fallback;
        }
    }

    private Long lastedMinutes(AlertRecord record) {
        Instant start = record.getFirstTriggeredAt();
        Instant end = record.getResolvedAt();
        if (start == null || end == null) {
            return null;
        }
        long minutes = Duration.between(start, end).toMinutes();
        return Long.valueOf(minutes < 0 ? 0 : minutes);
    }

    private String formatTime(Instant instant) {
        if (instant == null) {
            return null;
        }
        return ISO.format(instant.atOffset(ZoneOffset.UTC));
    }
}
