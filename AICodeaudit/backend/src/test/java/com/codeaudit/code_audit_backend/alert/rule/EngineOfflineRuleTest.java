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
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class EngineOfflineRuleTest {

    private EngineInstanceRepository instanceRepository;
    private EngineOfflineRule rule;

    @BeforeEach
    void setUp() {
        instanceRepository = mock(EngineInstanceRepository.class);
        rule = new EngineOfflineRule(instanceRepository, new AlertProperties(),
                Clock.fixed(Instant.parse("2026-10-10T08:00:00Z"), ZoneOffset.UTC));
    }

    private EngineInstance instance(String engine, String key, String status, String reason) {
        EngineInstance instance = new EngineInstance();
        instance.setEngineCode(engine);
        instance.setInstanceKey(key);
        instance.setStatus(status);
        instance.setOfflineReason(reason);
        instance.setLastHeartbeatAt(Instant.parse("2026-10-10T07:59:00Z"));
        return instance;
    }

    @Test
    void heartbeatTimeoutOfflineIsCriticalBreach() {
        when(instanceRepository.findAll()).thenReturn(Arrays.asList(
                instance("JAVA_DEEP", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_TIMEOUT)));

        List<AlertSignal> signals = rule.collect();

        assertTrue(signals.get(0).isBreach());
        assertEquals(AlertRecord.SEVERITY_CRITICAL, signals.get(0).getSeverity());
        assertEquals(AlertRecord.RULE_ENGINE_OFFLINE + ":JAVA_DEEP:worker-1", signals.get(0).getDedupKey());
        assertEquals(EngineInstance.REASON_TIMEOUT, signals.get(0).getMetric().get("offlineReason"));
        assertTrue(signals.get(0).isNotify());
    }

    @Test
    void gracefulShutdownStaysNormal() {
        when(instanceRepository.findAll()).thenReturn(Arrays.asList(
                instance("GO_DEEP", "worker-1", EngineInstance.STATUS_OFFLINE, EngineInstance.REASON_SHUTDOWN)));

        List<AlertSignal> signals = rule.collect();

        assertFalse(signals.get(0).isBreach());
        // 维度仍在批内，避免被状态机当作消失而误恢复其它维度
        assertEquals(1, signals.size());
    }

    @Test
    void onlineInstanceIsNormal() {
        when(instanceRepository.findAll()).thenReturn(Arrays.asList(
                instance("PHP_SAST", "worker-1", EngineInstance.STATUS_ONLINE, null)));

        List<AlertSignal> signals = rule.collect();

        assertFalse(signals.get(0).isBreach());
    }
}
