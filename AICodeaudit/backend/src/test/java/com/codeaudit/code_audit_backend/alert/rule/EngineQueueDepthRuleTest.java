package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertProperties;
import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.repository.EngineInstanceRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class EngineQueueDepthRuleTest {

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

    private EngineInstanceRepository instanceRepository;
    private AlertProperties properties;
    private TestClock clock;
    private EngineQueueDepthRule rule;

    @BeforeEach
    void setUp() {
        instanceRepository = mock(EngineInstanceRepository.class);
        properties = new AlertProperties();
        // 测试提速：窗口 10min、样本间隔 60s
        clock = new TestClock(Instant.parse("2026-10-10T08:00:00Z"));
        rule = new EngineQueueDepthRule(instanceRepository, properties, clock);
    }

    private EngineInstance online(String engine, String key, int maxConcurrency, int queueDepth) {
        EngineInstance instance = new EngineInstance();
        instance.setEngineCode(engine);
        instance.setInstanceKey(key);
        instance.setStatus(EngineInstance.STATUS_ONLINE);
        instance.setMaxConcurrency(maxConcurrency);
        instance.setQueueDepth(queueDepth);
        return instance;
    }

    private void stubInstances(EngineInstance... instances) {
        when(instanceRepository.findByStatus(anyString())).thenReturn(Arrays.asList(instances));
    }

    @Test
    void breachOnlyAfterSustainedMinutesAboveThreshold() {
        // 容量 64 → 阈值 48；深度 52 持续供样
        stubInstances(online("JAVA_DEEP", "worker-1", 64, 52));

        // 0~9 分钟：窗口未覆盖满 sustain，不触发
        for (int minute = 0; minute < 10; minute++) {
            List<AlertSignal> signals = rule.collect();
            assertFalse(signals.get(0).isBreach(), "minute " + minute + " should not breach");
            clock.advance(Duration.ofMinutes(1));
        }

        // 第 11 分钟：窗口覆盖 10min+ 且全部超阈值 → breach
        List<AlertSignal> signals = rule.collect();
        assertTrue(signals.get(0).isBreach());
        assertEquals(AlertRecord.SEVERITY_WARNING, signals.get(0).getSeverity());
        assertEquals(Integer.valueOf(48), signals.get(0).getMetric().get("threshold"));
        assertEquals(Integer.valueOf(52), signals.get(0).getMetric().get("value"));
    }

    @Test
    void dipBelowThresholdBreaksSustained() {
        stubInstances(online("GO_DEEP", "worker-1", 64, 52));
        for (int minute = 0; minute < 9; minute++) {
            rule.collect();
            clock.advance(Duration.ofMinutes(1));
        }
        // 第 9 分钟回落到 40（< 48）
        stubInstances(online("GO_DEEP", "worker-1", 64, 40));
        rule.collect();
        clock.advance(Duration.ofMinutes(1));
        stubInstances(online("GO_DEEP", "worker-1", 64, 52));
        List<AlertSignal> signals = rule.collect();

        // 历史样本中存在一次低于阈值 → 持续性被打断，不触发
        assertFalse(signals.get(0).isBreach());
    }

    @Test
    void thresholdAdaptsToInstanceCapacity() {
        // 容量 8 → 阈值 ceil(8*0.75)=6；深度 7 超阈值
        stubInstances(online("PHP_SAST", "edge-1", 8, 7));
        for (int minute = 0; minute <= 11; minute++) {
            rule.collect();
            clock.advance(Duration.ofMinutes(1));
        }
        List<AlertSignal> signals = rule.collect();
        assertEquals(Integer.valueOf(6), signals.get(0).getMetric().get("threshold"));
        assertTrue(signals.get(0).isBreach());
    }

    @Test
    void offlineInstanceClearsWindowAndDisappears() {
        stubInstances(online("NODE_SAST", "worker-1", 64, 52));
        for (int minute = 0; minute <= 11; minute++) {
            rule.collect();
            clock.advance(Duration.ofMinutes(1));
        }
        assertTrue(rule.collect().get(0).isBreach());

        // 实例下线：窗口清空，信号里维度消失（交状态机恢复）
        when(instanceRepository.findByStatus(anyString())).thenReturn(Arrays.<EngineInstance>asList());
        List<AlertSignal> signals = rule.collect();
        assertTrue(signals.isEmpty());
        assertTrue(rule.snapshotWindows().isEmpty());
    }
}
