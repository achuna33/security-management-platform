package com.codeaudit.code_audit_backend.alert;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AlertRecordRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AlertStateMachineTest {

    /** 可推进的时钟（Java 8 无 MutableClock，自备）。 */
    private static final class TestClock extends Clock {
        private Instant instant;

        TestClock(Instant start) {
            this.instant = start;
        }

        void advance(Duration duration) {
            instant = instant.plus(duration);
        }

        @Override
        public Instant instant() {
            return instant;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }

    private AlertRecordRepository repository;
    private AlertWebhookNotifier notifier;
    private AlertProperties properties;
    private TestClock clock;
    private AlertStateMachine stateMachine;
    private AtomicLong idSequence;

    @BeforeEach
    void setUp() {
        repository = mock(AlertRecordRepository.class);
        notifier = mock(AlertWebhookNotifier.class);
        properties = new AlertProperties();
        clock = new TestClock(Instant.parse("2026-10-10T08:00:00Z"));
        idSequence = new AtomicLong(100);
        when(repository.save(any(AlertRecord.class))).thenAnswer(invocation -> {
            AlertRecord record = invocation.getArgument(0);
            record.setId(idSequence.incrementAndGet());
            return record;
        });
        when(repository.findById(anyLong())).thenAnswer(invocation -> {
            AlertRecord record = new AlertRecord();
            record.setId((Long) invocation.getArgument(0));
            record.setStatus(AlertRecord.STATUS_FIRING);
            return Optional.of(record);
        });
        when(repository.markResolvedIfStillFiring(anyLong(), any(Instant.class))).thenReturn(1);
        stateMachine = new AlertStateMachine(repository, notifier, properties, new ObjectMapper(), clock);
    }

    private AlertSignal fallbackBreach(String engine) {
        return new AlertSignal(AlertRecord.RULE_FALLBACK_RATE,
                AlertRecord.RULE_FALLBACK_RATE + ":" + engine, true, AlertRecord.SEVERITY_WARNING)
                .dimension("engineCode", engine)
                .metric("name", "fallbackRatePercent")
                .metric("value", Double.valueOf(8.3))
                .metric("threshold", Double.valueOf(5.0))
                .summary("test breach");
    }

    private AlertSignal fallbackNormal(String engine) {
        return new AlertSignal(AlertRecord.RULE_FALLBACK_RATE,
                AlertRecord.RULE_FALLBACK_RATE + ":" + engine, false, AlertRecord.SEVERITY_WARNING);
    }

    @Test
    void breachShouldFireAfterDebounceRounds() {
        // 第 1 轮超标：默认去抖 2 轮，不触发
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(repository, never()).save(any(AlertRecord.class));

        // 第 2 轮超标：触发 + 通知
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        ArgumentCaptor<AlertRecord> captor = ArgumentCaptor.forClass(AlertRecord.class);
        verify(repository).save(captor.capture());
        AlertRecord saved = captor.getValue();
        assertEquals(AlertRecord.RULE_FALLBACK_RATE, saved.getRuleKey());
        assertEquals(AlertRecord.STATUS_FIRING, saved.getStatus());
        assertEquals(Double.valueOf(8.3), saved.getMetricValue());
        verify(notifier).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), eq(false));
    }

    @Test
    void noRepeatNotifyWithinCooldownButRepeatAfterCooldown() {
        properties.setCooldownMinutes(30);
        for (int i = 0; i < 2; i++) {
            stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        }
        verify(notifier, times(1)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());

        // cooldown 内持续超标：刷新值但不重发
        clock.advance(Duration.ofMinutes(10));
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(repository).refreshMetricIfStillFiring(anyLong(), any(), any(), any(), any(Instant.class));
        verify(notifier, times(1)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());

        // cooldown 到期仍超标：重发（repeat=true）
        clock.advance(Duration.ofMinutes(25));
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(notifier, times(2)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());
        verify(notifier).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), eq(true));
    }

    @Test
    void repeatNotifyBacksOffSoLongRunningAlertsStopNaggingEveryHalfHour() {
        // TODO-241 / OPS-06：重发间隔 30m → 1h → 2h …，封顶 cooldown × repeatBackoffMaxMultiplier
        properties.setCooldownMinutes(30);
        properties.setRepeatBackoffMaxMultiplier(4);
        for (int i = 0; i < 2; i++) {
            stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        }
        verify(notifier, times(1)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());

        clock.advance(Duration.ofMinutes(31));   // 首次重发：间隔仍为 30m
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(notifier, times(2)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());

        clock.advance(Duration.ofMinutes(31));   // 第二次重发需距上次 60m：31m 时不重发
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(notifier, times(2)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());

        clock.advance(Duration.ofMinutes(31));   // 累计 62m ≥ 60m：重发
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(notifier, times(3)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());

        clock.advance(Duration.ofMinutes(61));   // 第三次重发需 120m（封顶 4 × 30m）
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(notifier, times(3)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());

        clock.advance(Duration.ofMinutes(60));
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        verify(notifier, times(4)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());
    }

    @Test
    void repeatBackoffCanBeDisabledToKeepTheFlatCadence() {
        properties.setCooldownMinutes(30);
        properties.setRepeatBackoffMaxMultiplier(1);
        for (int i = 0; i < 2; i++) {
            stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        }
        for (int expected = 2; expected <= 4; expected++) {
            clock.advance(Duration.ofMinutes(31));
            stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
            verify(notifier, times(expected)).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());
        }
    }

    @Test
    void firingShouldResolveAfterTwoNormalRounds() {
        for (int i = 0; i < 2; i++) {
            stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        }
        // 第 1 轮正常：仍 firing
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackNormal("JAVA_DEEP")));
        verify(repository, never()).markResolvedIfStillFiring(anyLong(), any(Instant.class));
        // 第 2 轮正常：resolved + 恢复通知
        clock.advance(Duration.ofSeconds(60));
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackNormal("JAVA_DEEP")));
        verify(repository).markResolvedIfStillFiring(anyLong(), any(Instant.class));
        verify(notifier).notifyResolved(any(AlertRecord.class), any(AlertSignal.class));
    }

    @Test
    void disappearedDimensionShouldResolveImmediately() {
        for (int i = 0; i < 2; i++) {
            stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackBreach("JAVA_DEEP")));
        }
        // 维度从批次中消失（引擎行没了）
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackNormal("GO_DEEP")));
        verify(repository).markResolvedIfStillFiring(anyLong(), any(Instant.class));
    }

    @Test
    void batchShouldNotResolveOtherRulesDimensions() {
        AlertSignal engineBreach = new AlertSignal(AlertRecord.RULE_ENGINE_OFFLINE,
                AlertRecord.RULE_ENGINE_OFFLINE + ":JAVA_DEEP:worker-1", true, AlertRecord.SEVERITY_CRITICAL)
                .metric("name", "engineStatus");
        for (int i = 0; i < 2; i++) {
            stateMachine.submitBatch(AlertRecord.RULE_ENGINE_OFFLINE, Arrays.asList(engineBreach));
        }
        verify(repository).save(any(AlertRecord.class));

        // R1 的批次不应把 R3 的活跃维度误判为消失
        stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, Arrays.asList(fallbackNormal("JAVA_DEEP")));
        verify(repository, never()).markResolvedIfStillFiring(anyLong(), any(Instant.class));
    }

    @Test
    void silentSignalShouldRecordWithoutNotify() {
        AlertSignal silent = new AlertSignal(AlertRecord.RULE_ENGINE_OFFLINE,
                AlertRecord.RULE_ENGINE_OFFLINE + ":PHP_SAST:worker-1", true, AlertRecord.SEVERITY_INFO)
                .withoutNotify();
        for (int i = 0; i < 2; i++) {
            stateMachine.submitBatch(AlertRecord.RULE_ENGINE_OFFLINE, Arrays.asList(silent));
        }
        verify(repository).save(any(AlertRecord.class));
        verify(notifier, never()).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), anyBoolean());
    }

    @Test
    void reloadShouldAdoptExistingFiringRecords() {
        AlertRecord existing = new AlertRecord();
        existing.setId(900L);
        existing.setRuleKey(AlertRecord.RULE_ENGINE_OFFLINE);
        existing.setDedupKey(AlertRecord.RULE_ENGINE_OFFLINE + ":NODE_SAST:worker-1");
        existing.setStatus(AlertRecord.STATUS_FIRING);
        existing.setFirstTriggeredAt(clock.instant());
        when(repository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_FIRING))
                .thenReturn(Arrays.asList(existing));

        stateMachine.reloadFiringRecords();

        // 重载后持续超标不再走首触（save 不再发生），只在 cooldown 后重发
        clock.advance(Duration.ofMinutes(31));
        AlertSignal stillBreach = new AlertSignal(AlertRecord.RULE_ENGINE_OFFLINE,
                AlertRecord.RULE_ENGINE_OFFLINE + ":NODE_SAST:worker-1", true, AlertRecord.SEVERITY_CRITICAL);
        stateMachine.submitBatch(AlertRecord.RULE_ENGINE_OFFLINE, Arrays.asList(stillBreach));
        verify(repository, never()).save(any(AlertRecord.class));
        verify(notifier).notifyTriggered(any(AlertRecord.class), any(AlertSignal.class), eq(true));
    }

    @Test
    void debounceRoundsFallsBackForUnknownRule() {
        assertEquals(2, properties.debounceRoundsFor("unknown_rule"));
        assertTrue(properties.debounceRoundsFor(AlertRecord.RULE_ENGINE_QUEUE_DEPTH) >= 1);
        assertFalse(properties.getFallbackRate().isEnabled() == false);
        assertNotNull(properties.getEngineLoad());
    }
}
