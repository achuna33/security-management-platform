package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertProperties;
import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.repository.EngineInstanceRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class EngineOfflineRuleTest {

    private static final Instant NOW = Instant.parse("2026-10-10T08:00:00Z");

    private EngineInstanceRepository instanceRepository;
    private AlertProperties properties;
    private EngineOfflineRule rule;

    @BeforeEach
    void setUp() {
        instanceRepository = mock(EngineInstanceRepository.class);
        properties = new AlertProperties();
        rule = new EngineOfflineRule(instanceRepository, properties, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private EngineInstance instance(String engine, String key, String status, String reason, long secondsAgo) {
        EngineInstance instance = new EngineInstance();
        instance.setEngineCode(engine);
        instance.setInstanceKey(key);
        instance.setStatus(status);
        instance.setOfflineReason(reason);
        instance.setLastHeartbeatAt(NOW.minusSeconds(secondsAgo));
        instance.setLastOfflineAt(NOW.minusSeconds(secondsAgo));
        return instance;
    }

    private List<AlertSignal> collect(EngineInstance... instances) {
        when(instanceRepository.findAll()).thenReturn(Arrays.asList(instances));
        return rule.collect();
    }

    @Test
    void heartbeatTimeoutThatPersistsIsCriticalBreach() {
        // 已离线 4 分钟，超过抖动窗口（默认 180 秒）
        List<AlertSignal> signals = collect(
                instance("JAVA_DEEP", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 240));

        assertTrue(signals.get(0).isBreach());
        assertEquals(AlertRecord.SEVERITY_CRITICAL, signals.get(0).getSeverity());
        assertEquals(AlertRecord.RULE_ENGINE_OFFLINE + ":JAVA_DEEP:worker-1", signals.get(0).getDedupKey());
        assertEquals(EngineInstance.REASON_TIMEOUT, signals.get(0).getMetric().get("offlineReason"));
        assertEquals(240L, signals.get(0).getMetric().get("offlineSeconds"));
        assertTrue(signals.get(0).isNotify());
    }

    @Test
    void shortFlapWithinTheWindowDoesNotAlertButStaysInTheBatch() {
        // TODO-241 / OPS-04：心跳抖动（离线 60 秒后又恢复）不应再产生「严重」告警
        List<AlertSignal> signals = collect(
                instance("NODE_SAST", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 60));

        assertEquals(1, signals.size());
        assertFalse(signals.get(0).isBreach());
        assertEquals(EngineInstance.REASON_TIMEOUT, signals.get(0).getMetric().get("offlineReason"));
    }

    @Test
    void flapSuppressionCanBeSwitchedOff() {
        properties.getEngineOffline().setMinOfflineSeconds(0);

        List<AlertSignal> signals = collect(
                instance("NODE_SAST", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT, 60));

        assertTrue(signals.get(0).isBreach());
    }

    @Test
    void gracefulShutdownWithinTheGracePeriodStaysNormal() {
        List<AlertSignal> signals = collect(
                instance("GO_DEEP", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_SHUTDOWN, 300));

        assertFalse(signals.get(0).isBreach());
        // 维度仍在批内，避免被状态机当作消失而误恢复其它维度
        assertEquals(1, signals.size());
    }

    @Test
    void gracefulShutdownThatNeverComesBackAlertsAfterTheGracePeriod() {
        // TODO-241 / OPS-07：停了忘记拉起——下线 20 分钟仍未恢复（宽限默认 10 分钟）
        List<AlertSignal> signals = collect(
                instance("GO_DEEP", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_SHUTDOWN, 1200));

        assertTrue(signals.get(0).isBreach());
        assertEquals(AlertRecord.SEVERITY_CRITICAL, signals.get(0).getSeverity());
        assertEquals(EngineInstance.REASON_SHUTDOWN, signals.get(0).getMetric().get("offlineReason"));
        assertTrue(signals.get(0).isNotify());
    }

    @Test
    void shutdownGraceAlertingCanBeSwitchedOff() {
        properties.getEngineOffline().setShutdownGraceMinutes(0);

        List<AlertSignal> signals = collect(
                instance("GO_DEEP", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_SHUTDOWN, 86400));

        assertFalse(signals.get(0).isBreach());
    }

    @Test
    void instanceWithoutAnyTimestampIsTreatedAsLongOffline() {
        EngineInstance stale = new EngineInstance();
        stale.setEngineCode("CPP_SAST");
        stale.setInstanceKey("worker-9");
        stale.setStatus(EngineInstance.STATUS_OFFLINE);
        stale.setOfflineReason(EngineInstance.REASON_TIMEOUT);
        when(instanceRepository.findAll()).thenReturn(Collections.singletonList(stale));

        assertTrue(rule.collect().get(0).isBreach());
    }

    @Test
    void onlineInstanceIsNormal() {
        List<AlertSignal> signals = collect(
                instance("PHP_SAST", "worker-1", EngineInstance.STATUS_ONLINE, null, 5));

        assertFalse(signals.get(0).isBreach());
    }
}
