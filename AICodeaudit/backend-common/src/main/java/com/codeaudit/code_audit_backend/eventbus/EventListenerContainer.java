package com.codeaudit.code_audit_backend.eventbus;

import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.SmartLifecycle;
import org.springframework.stereotype.Component;

import com.codeaudit.common.event.EventEnvelope;

/**
 * 事件监听容器（微服务改造 M1）：为每个 {@link EventSubscription} 起一条后台
 * 消费循环（ensureConsumerGroup → pollWithIds → dispatch 去重 → ACK），
 * 弥补 M0 仅提供拉取原语、无常驻消费的缺口。
 *
 * <p>语义（对齐 RedisStreamEventBus javadoc 与总体设计方案 §5.7）：
 * <ul>
 *   <li>处理成功（含重复事件/无 handler 的跳过）→ ACK；</li>
 *   <li>handler 抛异常 → 不 ACK，消息留在 pending 由租约回收兜底重试；</li>
 *   <li>租约回收：每 {@code leaseRecoveryIntervalMillis} 扫描本组 pending，
 *       空闲超过 {@code leaseMillis} 的消息 XCLAIM 接管后按正常流程重试
 *       （含本消费者滞留消息；2 副本场景即接管死亡副本的消息）；</li>
 *   <li>轮询异常（如 Redis 断连）→ 退避 1s 后重试，容器不退出；</li>
 *   <li>空批次退避 200ms，避免空转（BLOCK 语义待 Lettuce 阻塞读验证后启用）。</li>
 * </ul>
 *
 * <p>容器仅在事件总线开启且存在订阅 bean 时启动；当前主干无订阅实现，
 * 默认零行为变化（M0 口径）。
 */
@Component
public class EventListenerContainer implements SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(EventListenerContainer.class);

    /** 空批次退避（毫秒）。 */
    static final long IDLE_BACKOFF_MILLIS = 200L;
    /** 轮询异常退避（毫秒）。 */
    static final long ERROR_BACKOFF_MILLIS = 1000L;

    private final ObjectProvider<RedisStreamEventBus> eventBusProvider;
    private final EventBusProperties properties;
    private final ObjectProvider<EventSubscription> subscriptionProvider;

    private final AtomicInteger dispatchedTotal = new AtomicInteger();
    private final AtomicInteger recoveredTotal = new AtomicInteger();
    private final ConcurrentHashMap<String, AtomicInteger> failedByStream =
            new ConcurrentHashMap<String, AtomicInteger>();
    private volatile ExecutorService executor;
    private volatile boolean running;

    public EventListenerContainer(ObjectProvider<RedisStreamEventBus> eventBusProvider,
            EventBusProperties properties,
            ObjectProvider<EventSubscription> subscriptionProvider) {
        this.eventBusProvider = eventBusProvider;
        this.properties = properties;
        this.subscriptionProvider = subscriptionProvider;
    }

    @Override
    public void start() {
        if (running) {
            return;
        }
        RedisStreamEventBus eventBus = eventBusProvider.getIfAvailable();
        if (eventBus == null || !properties.isEnabled()) {
            log.debug("event listener container not started: event bus disabled or absent");
            return;
        }
        List<EventSubscription> subscriptions = subscriptionProvider.stream().collect(
                java.util.stream.Collectors.toList());
        if (subscriptions.isEmpty()) {
            log.debug("event listener container not started: no subscriptions");
            return;
        }
        running = true;
        executor = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "event-listener");
            t.setDaemon(true);
            return t;
        });
        for (EventSubscription subscription : subscriptions) {
            String consumerName = resolveConsumerName(subscription.getStream());
            executor.submit(() -> consumeLoop(eventBus, subscription, consumerName));
        }
        log.info("event listener container started: {} subscription(s), group={}",
                subscriptions.size(), properties.getConsumerGroup());
    }

    /** 单条订阅的消费循环；仅在 stop() 置位后退出。 */
    void consumeLoop(RedisStreamEventBus eventBus, EventSubscription subscription, String consumerName) {
        String stream = subscription.getStream();
        Map<String, EventConsumerHandler> handlers =
                Collections.singletonMap(stream, subscription.getHandler());
        long lastRecoveryAt = System.currentTimeMillis();
        boolean groupReady = false;
        while (running) {
            if (!groupReady) {
                try {
                    eventBus.ensureConsumerGroup(stream);
                    groupReady = true;
                } catch (Exception ex) {
                    log.warn("consumer group initialization failed (retry after {}ms): stream={} err={}",
                            ERROR_BACKOFF_MILLIS, stream, ex.getMessage());
                    sleep(ERROR_BACKOFF_MILLIS);
                    continue;
                }
            }
            // 租约回收：到节奏后扫描 pending 并接管空闲超租约的消息重试
            long now = System.currentTimeMillis();
            if (now - lastRecoveryAt >= properties.getLeaseRecoveryIntervalMillis()) {
                lastRecoveryAt = now;
                try {
                    List<RedisStreamEventBus.ReceivedEvent> claimed = eventBus.claimIdle(
                            stream, consumerName, properties.getLeaseMillis(), properties.getPollMaxCount());
                    if (!claimed.isEmpty()) {
                        recoveredTotal.addAndGet(claimed.size());
                        processBatch(eventBus, stream, handlers, claimed);
                    }
                } catch (Exception ex) {
                    log.warn("lease recovery failed (retry next cycle): stream={} err={}",
                            stream, ex.getMessage());
                    if (RedisStreamEventBus.isMissingConsumerGroup(ex)) {
                        groupReady = false;
                        sleep(ERROR_BACKOFF_MILLIS);
                        continue;
                    }
                }
            }
            List<RedisStreamEventBus.ReceivedEvent> batch;
            try {
                batch = eventBus.pollWithIds(stream, consumerName);
            } catch (Exception ex) {
                if (RedisStreamEventBus.isMissingConsumerGroup(ex)) {
                    groupReady = false;
                }
                log.warn("event poll failed (retry after {}ms): stream={} err={}",
                        ERROR_BACKOFF_MILLIS, stream, ex.getMessage());
                sleep(ERROR_BACKOFF_MILLIS);
                continue;
            }
            if (batch.isEmpty()) {
                sleep(IDLE_BACKOFF_MILLIS);
                continue;
            }
            if (processBatch(eventBus, stream, handlers, batch)) {
                return;
            }
        }
    }

    /**
     * 处理一批消息（正常轮询批次或租约接管批次同语义）。
     *
     * @return true = stop 置位提前退出（未 ACK 的剩余批次留 pending 由租约回收接管）
     */
    private boolean processBatch(RedisStreamEventBus eventBus, String stream,
            Map<String, EventConsumerHandler> handlers, List<RedisStreamEventBus.ReceivedEvent> batch) {
        for (RedisStreamEventBus.ReceivedEvent event : batch) {
            if (!running) {
                return true; // 未 ACK 的剩余批次留 pending 由租约回收接管
            }
            EventEnvelope envelope = event.getEnvelope();
            try {
                boolean dispatched = eventBus.dispatch(envelope, handlers);
                eventBus.acknowledge(stream, event.getRecordId());
                if (dispatched) {
                    dispatchedTotal.incrementAndGet();
                }
            } catch (Exception ex) {
                failedByStream.computeIfAbsent(stream, k -> new AtomicInteger()).incrementAndGet();
                log.warn("event dispatch failed (left pending for lease recovery): stream={} eventId={} err={}",
                        stream, envelope.getEventId(), ex.getMessage());
                // 不 ACK：pending 由租约回收重试；继续处理同批后续消息
            }
        }
        return false;
    }

    /** 消费者名：组 + 实例标识（主机名-PID），副本间互不相同。 */
    String resolveConsumerName(String stream) {
        String host;
        try {
            host = InetAddress.getLocalHost().getHostName();
        } catch (Exception ex) {
            host = "unknown";
        }
        String pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
        return properties.getConsumerGroup() + "-" + host + "-" + pid;
    }

    private void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public void stop() {
        running = false;
        if (executor != null) {
            executor.shutdownNow();
            try {
                executor.awaitTermination(5, TimeUnit.SECONDS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
        log.info("event listener container stopped: dispatchedTotal={} recoveredTotal={} failedByStream={}",
                dispatchedTotal.get(), recoveredTotal.get(), failedByStream);
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    @Override
    public boolean isAutoStartup() {
        return true;
    }

    @Override
    public int getPhase() {
        // 晚于常规 bean 启动、早于其停止
        return Integer.MAX_VALUE - 100;
    }

    /** 可观测：累计成功分发数（供 actuator 指标/对账使用）。 */
    public int getDispatchedTotal() {
        return dispatchedTotal.get();
    }

    /** 可观测：租约回收累计接管消息数。 */
    public int getRecoveredTotal() {
        return recoveredTotal.get();
    }

    /** 可观测：按流统计的分发失败数（失败消息留 pending 重投）。 */
    public Map<String, AtomicInteger> getFailedByStream() {
        return Collections.unmodifiableMap(failedByStream);
    }
}
