package com.codeaudit.code_audit_backend.eventbus;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.data.redis.connection.stream.Consumer;
import org.springframework.data.redis.connection.stream.MapRecord;
import org.springframework.data.redis.connection.stream.ReadOffset;
import org.springframework.data.redis.connection.stream.StreamOffset;
import org.springframework.data.redis.connection.stream.StreamReadOptions;
import org.springframework.data.redis.core.StringRedisTemplate;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.utils.MdcConstants;
import com.codeaudit.common.event.AuditEvents;
import com.codeaudit.common.event.EventEnvelope;

/**
 * Redis Streams 事件总线（微服务改造 M0）。
 *
 * <p>Stream 名与事件名一致（evt.scan.requested 等，见 {@link AuditEvents}）；
 * 消息体为单字段 {"envelope": <EventEnvelope JSON>}；跨语言契约见
 * contracts/events/envelope.schema.json。
 *
 * <p>MySQL 仍是任务与业务结果的事实源（见《审计节点集群部署方案》§13），
 * 本总线只承担分发；消费幂等 = eventId SETNX 去重 + 业务自然键 upsert 双保险。
 */
public class RedisStreamEventBus {

    private static final Logger log = LoggerFactory.getLogger(RedisStreamEventBus.class);

    /** Stream 消息中信封字段名。 */
    public static final String ENVELOPE_FIELD = "envelope";

    private static final String DEDUP_KEY_PREFIX = "evt:dedup:";

    private final StringRedisTemplate redisTemplate;
    private final EventBusProperties properties;

    public RedisStreamEventBus(StringRedisTemplate redisTemplate, EventBusProperties properties) {
        this.redisTemplate = redisTemplate;
        this.properties = properties;
    }

    /**
     * 发布事件：信封自动填充 eventId/occurredAt/producer/traceId（取当前 MDC）。
     *
     * @return 已发布的信封（调用方可持久化 eventId 供对账）。
     */
    public EventEnvelope publish(String eventType, Map<String, Object> payload, String partitionKey) {
        if (!AuditEvents.isKnown(eventType)) {
            throw new IllegalArgumentException("unknown event type: " + eventType);
        }
        String traceId = MDC.get(MdcConstants.REQUEST_ID);
        EventEnvelope envelope = EventEnvelope.of(eventType, properties.getProducer(), partitionKey, traceId, payload);
        redisTemplate.opsForStream().add(eventType, toRecord(envelope));
        log.debug("event published: type={} eventId={}", eventType, envelope.getEventId());
        return envelope;
    }

    /** 构造 Stream 消息（单字段 envelope JSON；契约见 contracts/events/envelope.schema.json）。 */
    Map<String, String> buildRecordMap(String eventType, Map<String, Object> payload, String partitionKey,
            String traceId) {
        EventEnvelope envelope = EventEnvelope.of(eventType, properties.getProducer(), partitionKey, traceId, payload);
        return toRecord(envelope);
    }

    private static Map<String, String> toRecord(EventEnvelope envelope) {
        Map<String, String> record = new HashMap<String, String>();
        record.put(ENVELOPE_FIELD, JSON.toJSONString(envelope));
        return record;
    }

    /**
     * 确保消费组存在（幂等）。
     *
     * <p>Redis 的 XGROUP CREATE 要求 stream 已存在（spring-data-redis 无 MKSTREAM 变体），
     * 故 stream 缺失时先写入一条 bootstrap 占位信封：eventType=evt.bootstrap 通过
     * 信封校验但无注册 handler，消费端记 WARN 后跳过，不影响业务事件。
     */
    public void ensureConsumerGroup(String stream) {
        try {
            if (Boolean.FALSE.equals(redisTemplate.hasKey(stream))) {
                EventEnvelope bootstrap = EventEnvelope.of("evt.bootstrap", properties.getProducer(),
                        null, null, java.util.Collections.<String, Object>emptyMap());
                redisTemplate.opsForStream().add(stream, toRecord(bootstrap));
            }
            redisTemplate.opsForStream().createGroup(stream, ReadOffset.from("0"), properties.getConsumerGroup());
        } catch (RuntimeException ex) {
            if (!hasRedisError(ex, "BUSYGROUP")) {
                throw ex;
            }
            log.debug("consumer group already exists for {}", stream);
        }
    }

    /** Spring wraps Redis command errors; inspect the cause chain for the exact error code. */
    static boolean isMissingConsumerGroup(Throwable failure) {
        return hasRedisError(failure, "NOGROUP");
    }

    private static boolean hasRedisError(Throwable failure, String code) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            String message = cause.getMessage();
            if (message != null && (message.equals(code) || message.startsWith(code + " "))) {
                return true;
            }
        }
        return false;
    }

    /**
     * 以 XREADGROUP 拉取一批事件并解析信封；无消息返回空列表。
     *
     * <p>{@code pollTimeoutMillis=0}（默认）为非阻塞读：无新消息立即返回空，
     * 由调用方控制重试节奏。正值将附加 BLOCK 选项——注意当前 Lettuce 同步
     * read + BLOCK 的组合在实测中会使命令挂起至 60s 超时（消息已投递但响应
     * 未回线程），BLOCK 语义待 M1 迁移 StreamMessageListenerContainer 时一并
     * 验证，M0 全部使用非阻塞轮询。
     */
    public List<EventEnvelope> poll(String stream, String consumerName) {
        StreamReadOptions options = StreamReadOptions.empty().count(properties.getPollMaxCount());
        if (properties.getPollTimeoutMillis() > 0) {
            options = options.block(Duration.ofMillis(properties.getPollTimeoutMillis()));
        }
        List<MapRecord<String, Object, Object>> records = redisTemplate.opsForStream().read(
                Consumer.from(properties.getConsumerGroup(), consumerName),
                options,
                StreamOffset.create(stream, ReadOffset.lastConsumed()));
        if (records == null || records.isEmpty()) {
            return Collections.emptyList();
        }
        List<EventEnvelope> envelopes = new ArrayList<EventEnvelope>(records.size());
        for (MapRecord<String, Object, Object> record : records) {
            envelopes.add(parseEnvelope(record));
        }
        return envelopes;
    }

    /**
     * 以 XREADGROUP 拉取一批事件并保留 Stream 记录 ID（供 ACK）；无消息返回空列表。
     *
     * <p>BLOCK/非阻塞语义同 {@link #poll}；M1 消费端（EventListenerContainer）使用本方法。
     */
    public List<ReceivedEvent> pollWithIds(String stream, String consumerName) {
        StreamReadOptions options = StreamReadOptions.empty().count(properties.getPollMaxCount());
        if (properties.getPollTimeoutMillis() > 0) {
            options = options.block(Duration.ofMillis(properties.getPollTimeoutMillis()));
        }
        List<MapRecord<String, Object, Object>> records = redisTemplate.opsForStream().read(
                Consumer.from(properties.getConsumerGroup(), consumerName),
                options,
                StreamOffset.create(stream, ReadOffset.lastConsumed()));
        if (records == null || records.isEmpty()) {
            return Collections.emptyList();
        }
        List<ReceivedEvent> received = new ArrayList<ReceivedEvent>(records.size());
        for (MapRecord<String, Object, Object> record : records) {
            received.add(new ReceivedEvent(record.getId().getValue(), parseEnvelope(record)));
        }
        return received;
    }

    /** 一条已拉取的事件：Stream 记录 ID（ACK 回执）+ 解析校验后的信封。 */
    public static final class ReceivedEvent {
        private final String recordId;
        private final EventEnvelope envelope;

        public ReceivedEvent(String recordId, EventEnvelope envelope) {
            this.recordId = recordId;
            this.envelope = envelope;
        }

        public String getRecordId() {
            return recordId;
        }

        public EventEnvelope getEnvelope() {
            return envelope;
        }
    }

    /** ACK 单条消息（处理成功后调用；失败不 ACK 由 pending 重投）。 */
    public void acknowledge(String stream, String messageId) {
        redisTemplate.opsForStream().acknowledge(stream, properties.getConsumerGroup(), messageId);
    }

    /**
     * eventId 幂等去重：SETNX + TTL，true = 首次见到该事件。
     */
    public boolean tryAcquireDedup(String eventId) {
        Boolean first = redisTemplate.opsForValue().setIfAbsent(DEDUP_KEY_PREFIX + eventId, "1",
                Duration.ofSeconds(properties.getDedupTtlSeconds()));
        return Boolean.TRUE.equals(first);
    }

    /** 释放去重键：handler 失败时回滚占位，使 pending 重投/租约接管后可真正重试。 */
    public void releaseDedup(String eventId) {
        redisTemplate.delete(DEDUP_KEY_PREFIX + eventId);
    }

    /**
     * 分发一条事件：去重占位 → 按事件类型找 handler → 执行。
     *
     * <p>handler 抛异常时释放去重占位再向上抛出——否则占位键会让重投消息被判为
     * "重复事件"直接 ACK，失败消息永远等不到真正重试（M1 租约回收配套修复）。
     *
     * @return true = 已分发给 handler；false = 重复事件或无注册 handler（调用方仍应 ACK）。
     */
    public boolean dispatch(EventEnvelope envelope, Map<String, EventConsumerHandler> handlers) throws Exception {
        if (!tryAcquireDedup(envelope.getEventId())) {
            log.debug("duplicate event skipped: eventId={}", envelope.getEventId());
            return false;
        }
        EventConsumerHandler handler = handlers.get(envelope.getEventType());
        if (handler == null) {
            log.warn("no handler registered for event type: {}", envelope.getEventType());
            return false;
        }
        try {
            handler.handle(envelope);
        } catch (Exception ex) {
            releaseDedup(envelope.getEventId());
            throw ex;
        }
        return true;
    }

    /**
     * 租约回收（M1，2 副本安全）：扫描本组 pending 中空闲 ≥ {@code minIdleMillis}
     * 的消息并 XCLAIM 接管到 {@code consumerName} 名下返回，由调用方按正常流程
     * dispatch + ACK。接管范围含本消费者自身的滞留 pending——单副本场景下
     * handler 瞬时失败的消息也依赖该路径重试（重试节奏 = 租约时长）。
     *
     * <p>spring-data-redis 2.7 无 XAUTOCLAIM 封装，等价实现为 XPENDING（范围查）
     * + XCLAIM；{@code maxCount} 限制单次接管量，避免长尾积压阻塞消费循环。
     */
    public List<ReceivedEvent> claimIdle(String stream, String consumerName, long minIdleMillis, int maxCount) {
        org.springframework.data.redis.connection.stream.PendingMessages pending = redisTemplate.opsForStream()
                .pending(stream, properties.getConsumerGroup(),
                        org.springframework.data.domain.Range.unbounded(), maxCount);
        if (pending == null || pending.isEmpty()) {
            return Collections.emptyList();
        }
        List<org.springframework.data.redis.connection.stream.RecordId> staleIds =
                new ArrayList<org.springframework.data.redis.connection.stream.RecordId>();
        for (org.springframework.data.redis.connection.stream.PendingMessage message : pending) {
            if (message.getElapsedTimeSinceLastDelivery().toMillis() >= minIdleMillis) {
                staleIds.add(message.getId());
            }
        }
        if (staleIds.isEmpty()) {
            return Collections.emptyList();
        }
        List<MapRecord<String, Object, Object>> claimed = redisTemplate.opsForStream().claim(stream,
                properties.getConsumerGroup(), consumerName, Duration.ofMillis(minIdleMillis),
                staleIds.toArray(new org.springframework.data.redis.connection.stream.RecordId[0]));
        if (claimed == null || claimed.isEmpty()) {
            return Collections.emptyList();
        }
        List<ReceivedEvent> received = new ArrayList<ReceivedEvent>(claimed.size());
        for (MapRecord<String, Object, Object> record : claimed) {
            received.add(new ReceivedEvent(record.getId().getValue(), parseEnvelope(record)));
        }
        log.info("lease recovery claimed {} pending message(s) on stream {} to consumer {}",
                received.size(), stream, consumerName);
        return received;
    }

    /** 从 Stream 记录解析并校验信封。 */
    public static EventEnvelope parseEnvelope(MapRecord<String, Object, Object> record) {
        Object raw = record.getValue().get(ENVELOPE_FIELD);
        if (raw == null) {
            throw new IllegalArgumentException("missing field '" + ENVELOPE_FIELD + "' in stream record");
        }
        EventEnvelope envelope = JSON.parseObject(String.valueOf(raw), EventEnvelope.class);
        envelope.validate();
        return envelope;
    }
}
