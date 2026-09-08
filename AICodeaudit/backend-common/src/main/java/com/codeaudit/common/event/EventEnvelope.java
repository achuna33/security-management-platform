package com.codeaudit.common.event;

import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.UUID;

/**
 * 跨服务事件信封（微服务改造 M0，契约见 contracts/events/envelope.schema.json）。
 *
 * <p>所有 {@code evt.*} Redis Streams 事件统一使用本信封；payload 才是各事件
 * 自己的 schema（payloadSchemaVersion 对应 contracts/events 下同名 schema 的版本）。
 *
 * <p>JSON 字段名与属性名一致（camelCase），各服务（Java/Go）按同名规则序列化。
 */
public class EventEnvelope {

    public static final int CURRENT_SCHEMA_VERSION = 1;

    /** 事件类型前缀约束（见 {@link AuditEvents}）。 */
    public static final String EVENT_TYPE_PREFIX = "evt.";

    private String eventId;
    private String eventType;
    /** RFC3339 / ISO-8601 UTC 字符串。 */
    private String occurredAt;
    /** 产生方服务名，如 platform-core / scan-orchestrator / finding-registry。 */
    private String producer;
    /** 分区键（taskId/projectId），同一键事件保序。 */
    private String partitionKey;
    /** 贯穿网关→服务→事件的链路标识，取自 MDC requestId；可为 null（非请求上下文）。 */
    private String traceId;
    private int payloadSchemaVersion = CURRENT_SCHEMA_VERSION;
    private Map<String, Object> payload = Collections.emptyMap();

    public static EventEnvelope of(String eventType, String producer, String partitionKey, String traceId,
            Map<String, Object> payload) {
        EventEnvelope envelope = new EventEnvelope();
        envelope.setEventId(UUID.randomUUID().toString());
        envelope.setEventType(eventType);
        envelope.setOccurredAt(Instant.now().toString());
        envelope.setProducer(producer);
        envelope.setPartitionKey(partitionKey);
        envelope.setTraceId(traceId);
        envelope.setPayloadSchemaVersion(CURRENT_SCHEMA_VERSION);
        envelope.setPayload(payload == null ? Collections.<String, Object>emptyMap() : payload);
        envelope.validate();
        return envelope;
    }

    /** 校验必填字段与事件名格式；不合法抛 {@link IllegalArgumentException}。 */
    public void validate() {
        require(eventId, "eventId");
        require(eventType, "eventType");
        require(occurredAt, "occurredAt");
        require(producer, "producer");
        if (eventType != null && !eventType.startsWith(EVENT_TYPE_PREFIX)) {
            throw new IllegalArgumentException("eventType must start with '" + EVENT_TYPE_PREFIX + "': " + eventType);
        }
        if (payloadSchemaVersion <= 0) {
            throw new IllegalArgumentException("payloadSchemaVersion must be positive: " + payloadSchemaVersion);
        }
    }

    private static void require(String value, String field) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("EventEnvelope field '" + field + "' must not be blank");
        }
    }

    public String getEventId() {
        return eventId;
    }

    public void setEventId(String eventId) {
        this.eventId = eventId;
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = eventType;
    }

    public String getOccurredAt() {
        return occurredAt;
    }

    public void setOccurredAt(String occurredAt) {
        this.occurredAt = occurredAt;
    }

    public String getProducer() {
        return producer;
    }

    public void setProducer(String producer) {
        this.producer = producer;
    }

    public String getPartitionKey() {
        return partitionKey;
    }

    public void setPartitionKey(String partitionKey) {
        this.partitionKey = partitionKey;
    }

    public String getTraceId() {
        return traceId;
    }

    public void setTraceId(String traceId) {
        this.traceId = traceId;
    }

    public int getPayloadSchemaVersion() {
        return payloadSchemaVersion;
    }

    public void setPayloadSchemaVersion(int payloadSchemaVersion) {
        this.payloadSchemaVersion = payloadSchemaVersion;
    }

    public Map<String, Object> getPayload() {
        return payload;
    }

    public void setPayload(Map<String, Object> payload) {
        this.payload = payload == null ? Collections.<String, Object>emptyMap() : payload;
    }
}
