package com.codeaudit.code_audit_backend.eventbus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.RedisSystemException;

import com.codeaudit.common.event.AuditEvents;
import com.codeaudit.common.event.EventEnvelope;

class EventListenerContainerTest {

    private static final String STREAM = AuditEvents.SCAN_REQUESTED;

    @SuppressWarnings("unchecked")
    private final ObjectProvider<RedisStreamEventBus> eventBusProvider = mock(ObjectProvider.class);
    private final RedisStreamEventBus eventBus = mock(RedisStreamEventBus.class);
    @SuppressWarnings("unchecked")
    private final ObjectProvider<EventSubscription> subscriptionProvider = mock(ObjectProvider.class);

    private EventBusProperties properties;
    private EventListenerContainer container;

    @BeforeEach
    void setUp() {
        properties = new EventBusProperties();
        properties.setEnabled(true);
        container = new EventListenerContainer(eventBusProvider, properties, subscriptionProvider);
    }

    private EventSubscription subscription() {
        return new EventSubscription() {
            @Override
            public String getStream() {
                return STREAM;
            }

            @Override
            public EventConsumerHandler getHandler() {
                return envelope -> {
                };
            }
        };
    }

    private RedisStreamEventBus.ReceivedEvent receivedEvent(String recordId) {
        EventEnvelope envelope = EventEnvelope.of(STREAM, "test", "1001", "trace-1",
                Collections.<String, Object>singletonMap("taskId", 1001L));
        return new RedisStreamEventBus.ReceivedEvent(recordId, envelope);
    }

    @Test
    void shouldNotStartWhenEventBusAbsent() {
        when(eventBusProvider.getIfAvailable()).thenReturn(null);

        container.start();

        assertFalse(container.isRunning());
        verify(eventBus, never()).pollWithIds(anyString(), anyString());
    }

    @Test
    void shouldNotStartWhenDisabled() {
        properties.setEnabled(false);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);

        container.start();

        assertFalse(container.isRunning());
        verify(eventBus, never()).pollWithIds(anyString(), anyString());
    }

    @Test
    void shouldNotStartWhenNoSubscriptions() {
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.empty());

        container.start();

        assertFalse(container.isRunning());
        verify(eventBus, never()).ensureConsumerGroup(anyString());
    }

    @Test
    void shouldConsumeDispatchAndAcknowledge() throws Exception {
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        java.util.concurrent.atomic.AtomicBoolean firstPoll = new java.util.concurrent.atomic.AtomicBoolean(true);
        when(eventBus.pollWithIds(eq(STREAM), anyString())).thenAnswer(inv -> {
            // 首批返回一条消息，其后空批次（进入退避）
            if (firstPoll.compareAndSet(true, false)) {
                return Collections.singletonList(receivedEvent("1-1"));
            }
            return Collections.emptyList();
        });
        when(eventBus.dispatch(any(EventEnvelope.class), anyMap())).thenReturn(true);
        doAnswer(inv -> {
            ackLatch.countDown();
            return null;
        }).when(eventBus).acknowledge(eq(STREAM), eq("1-1"));

        container.start();
        assertTrue(container.isRunning());
        assertTrue(ackLatch.await(5, TimeUnit.SECONDS), "消息应在 5s 内被 ACK");
        container.stop();

        verify(eventBus).ensureConsumerGroup(STREAM);
        verify(eventBus).dispatch(any(EventEnvelope.class), anyMap());
        verify(eventBus).acknowledge(STREAM, "1-1");
        assertEquals(1, container.getDispatchedTotal());
    }

    private final CountDownLatch ackLatch = new CountDownLatch(1);

    @Test
    void shouldRetryGroupCreationAfterRedisIsUnavailableAtStartup() throws Exception {
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        doThrow(new RedisConnectionFailureException("Redis unavailable"))
                .doNothing().when(eventBus).ensureConsumerGroup(STREAM);
        when(eventBus.pollWithIds(eq(STREAM), anyString()))
                .thenReturn(Collections.singletonList(receivedEvent("4-1")))
                .thenReturn(Collections.emptyList());
        when(eventBus.dispatch(any(EventEnvelope.class), anyMap())).thenReturn(true);
        doAnswer(inv -> {
            ackLatch.countDown();
            return null;
        }).when(eventBus).acknowledge(STREAM, "4-1");

        try {
            container.start();
            assertTrue(ackLatch.await(5, TimeUnit.SECONDS), "Redis 恢复后应自动建组并消费");
        } finally {
            container.stop();
        }

        InOrder order = inOrder(eventBus);
        order.verify(eventBus, times(2)).ensureConsumerGroup(STREAM);
        order.verify(eventBus).pollWithIds(eq(STREAM), anyString());
        verify(eventBus).acknowledge(STREAM, "4-1");
        assertEquals(1, container.getDispatchedTotal());
    }

    @Test
    void shouldRecreateGroupWhenPollingReportsMissingGroup() throws Exception {
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        when(eventBus.pollWithIds(eq(STREAM), anyString()))
                .thenReturn(Collections.singletonList(receivedEvent("5-1")))
                .thenThrow(missingGroup())
                .thenReturn(Collections.singletonList(receivedEvent("5-2")))
                .thenReturn(Collections.emptyList());
        when(eventBus.dispatch(any(EventEnvelope.class), anyMap())).thenReturn(true);
        doAnswer(inv -> {
            ackLatch.countDown();
            return null;
        }).when(eventBus).acknowledge(STREAM, "5-2");

        try {
            container.start();
            assertTrue(ackLatch.await(5, TimeUnit.SECONDS), "运行期间组丢失后应重建并恢复 ACK");
        } finally {
            container.stop();
        }

        verify(eventBus, times(2)).ensureConsumerGroup(STREAM);
        verify(eventBus).acknowledge(STREAM, "5-1");
        verify(eventBus).acknowledge(STREAM, "5-2");
        assertEquals(2, container.getDispatchedTotal());
    }

    @Test
    void shouldRecreateGroupWhenLeaseRecoveryReportsMissingGroup() throws Exception {
        properties.setLeaseRecoveryIntervalMillis(0L);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        when(eventBus.claimIdle(eq(STREAM), anyString(), anyLong(), anyInt()))
                .thenThrow(missingGroup()).thenReturn(Collections.emptyList());
        when(eventBus.pollWithIds(eq(STREAM), anyString()))
                .thenReturn(Collections.singletonList(receivedEvent("6-1")))
                .thenReturn(Collections.emptyList());
        when(eventBus.dispatch(any(EventEnvelope.class), anyMap())).thenReturn(true);
        doAnswer(inv -> {
            ackLatch.countDown();
            return null;
        }).when(eventBus).acknowledge(STREAM, "6-1");

        try {
            container.start();
            assertTrue(ackLatch.await(5, TimeUnit.SECONDS), "租约回收发现组丢失后也应重建消费组");
        } finally {
            container.stop();
        }

        InOrder order = inOrder(eventBus);
        order.verify(eventBus).ensureConsumerGroup(STREAM);
        order.verify(eventBus).claimIdle(eq(STREAM), anyString(), anyLong(), anyInt());
        order.verify(eventBus).ensureConsumerGroup(STREAM);
        order.verify(eventBus).pollWithIds(eq(STREAM), anyString());
        verify(eventBus).acknowledge(STREAM, "6-1");
    }

    private RedisSystemException missingGroup() {
        return new RedisSystemException("Error in execution",
                new IllegalStateException("NOGROUP No such key or consumer group"));
    }

    @Test
    void shouldNotAcknowledgeWhenDispatchFails() throws Exception {
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        when(eventBus.pollWithIds(eq(STREAM), anyString()))
                .thenReturn(Collections.singletonList(receivedEvent("2-1")));
        when(eventBus.dispatch(any(EventEnvelope.class), anyMap()))
                .thenThrow(new IllegalStateException("handler failed"));

        container.start();
        // 等待失败计数出现（说明至少处理过一条），随后验证从未 ACK
        verify(eventBus, timeout(5000).atLeastOnce()).dispatch(any(EventEnvelope.class), anyMap());
        container.stop();

        verify(eventBus, never()).acknowledge(anyString(), anyString());
        assertTrue(container.getFailedByStream().get(STREAM).get() > 0, "失败应计入 failedByStream");
    }

    @Test
    void shouldAcknowledgeWhenDuplicateOrNoHandler() throws Exception {
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        CountDownLatch dupAck = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean firstPoll = new java.util.concurrent.atomic.AtomicBoolean(true);
        when(eventBus.pollWithIds(eq(STREAM), anyString())).thenAnswer(inv -> {
            if (firstPoll.compareAndSet(true, false)) {
                return Collections.singletonList(receivedEvent("3-1"));
            }
            return Collections.emptyList();
        });
        // dispatch 返回 false = 重复事件或无 handler，仍应 ACK 防止 pending 堆积
        when(eventBus.dispatch(any(EventEnvelope.class), anyMap())).thenReturn(false);
        doAnswer(inv -> {
            dupAck.countDown();
            return null;
        }).when(eventBus).acknowledge(eq(STREAM), eq("3-1"));

        container.start();
        assertTrue(dupAck.await(5, TimeUnit.SECONDS), "重复/无 handler 事件也应 ACK");
        container.stop();
        assertEquals(0, container.getDispatchedTotal());
    }

    @Test
    void shouldRecoverStalePendingViaLeaseClaim() throws Exception {
        // 租约回收节奏置 0：每个循环都做一次接管扫描
        properties.setLeaseRecoveryIntervalMillis(0L);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        when(eventBus.pollWithIds(eq(STREAM), anyString())).thenReturn(Collections.emptyList());
        java.util.concurrent.atomic.AtomicBoolean firstClaim = new java.util.concurrent.atomic.AtomicBoolean(true);
        when(eventBus.claimIdle(eq(STREAM), anyString(), anyLong(), anyInt())).thenAnswer(inv -> {
            // 首轮接管到一条滞留消息，其后无滞留
            if (firstClaim.compareAndSet(true, false)) {
                return Collections.singletonList(receivedEvent("9-9"));
            }
            return Collections.emptyList();
        });
        when(eventBus.dispatch(any(EventEnvelope.class), anyMap())).thenReturn(true);
        CountDownLatch recoveredAck = new CountDownLatch(1);
        doAnswer(inv -> {
            recoveredAck.countDown();
            return null;
        }).when(eventBus).acknowledge(eq(STREAM), eq("9-9"));

        container.start();
        assertTrue(recoveredAck.await(5, TimeUnit.SECONDS), "接管的消息应在 5s 内被处理并 ACK");
        container.stop();

        assertEquals(1, container.getRecoveredTotal(), "接管量应计入 recoveredTotal");
        assertEquals(1, container.getDispatchedTotal(), "接管消息按正常流程分发");
    }

    @Test
    void leaseRecoveryFailureShouldNotBreakConsumeLoop() throws Exception {
        properties.setLeaseRecoveryIntervalMillis(0L);
        when(eventBusProvider.getIfAvailable()).thenReturn(eventBus);
        when(subscriptionProvider.stream()).thenReturn(Stream.of(subscription()));
        when(eventBus.claimIdle(eq(STREAM), anyString(), anyLong(), anyInt()))
                .thenThrow(new IllegalStateException("redis flaky"));
        CountDownLatch polled = new CountDownLatch(3);
        doAnswer(inv -> {
            polled.countDown();
            return Collections.emptyList();
        }).when(eventBus).pollWithIds(eq(STREAM), anyString());

        container.start();
        assertTrue(polled.await(5, TimeUnit.SECONDS), "接管扫描异常不应中断正常轮询");
        container.stop();
        assertTrue(container.getFailedByStream().isEmpty(), "接管扫描异常不计入分发失败");
    }

    @Test
    void consumerNameShouldContainGroupAndInstanceId() {
        String name = container.resolveConsumerName(STREAM);
        assertTrue(name.startsWith(properties.getConsumerGroup() + "-"),
                "消费者名应以消费组开头: " + name);
        assertTrue(name.length() > properties.getConsumerGroup().length() + 1,
                "消费者名应带实例标识: " + name);
    }
}
