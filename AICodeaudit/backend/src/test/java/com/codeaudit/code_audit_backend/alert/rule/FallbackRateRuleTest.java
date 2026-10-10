package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertProperties;
import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository.DegradedReasonProjection;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository.FallbackRateProjection;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class FallbackRateRuleTest {

    private AnalysisRunRepository analysisRunRepository;
    private AlertProperties properties;
    private FallbackRateRule rule;

    @BeforeEach
    void setUp() {
        analysisRunRepository = mock(AnalysisRunRepository.class);
        properties = new AlertProperties();
        rule = new FallbackRateRule(analysisRunRepository, properties,
                Clock.fixed(Instant.parse("2026-10-10T08:00:00Z"), ZoneOffset.UTC));
    }

    private FallbackRateProjection projection(final String engine, final long total, final long degraded) {
        return new FallbackRateProjection() {
            @Override
            public String getEngineCode() {
                return engine;
            }

            @Override
            public long getTotal() {
                return total;
            }

            @Override
            public long getDegraded() {
                return degraded;
            }
        };
    }

    private DegradedReasonProjection reason(final String name, final long count) {
        return new DegradedReasonProjection() {
            @Override
            public String getReason() {
                return name;
            }

            @Override
            public long getCount() {
                return count;
            }
        };
    }

    @Test
    void breachWhenRateExceedsThresholdWithEnoughSamples() {
        when(analysisRunRepository.aggregateFallbackStats(any())).thenReturn(Arrays.asList(
                projection("JAVA_DEEP", 36, 3)));
        when(analysisRunRepository.aggregateDegradedReasons(any(), eq("JAVA_DEEP")))
                .thenReturn(Arrays.asList(reason("JAVA_DEEP_COMPAT_FALLBACK", 3)));

        List<AlertSignal> signals = rule.collect();

        assertEquals(1, signals.size());
        assertTrue(signals.get(0).isBreach());
        assertEquals(AlertRecord.RULE_FALLBACK_RATE + ":JAVA_DEEP", signals.get(0).getDedupKey());
        assertEquals(Double.valueOf(8.3), signals.get(0).getMetric().get("value"));
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> reasons =
                (java.util.Map<String, Object>) signals.get(0).getWindowSummary().get("degradedReasons");
        assertEquals(Long.valueOf(3L), reasons.get("JAVA_DEEP_COMPAT_FALLBACK"));
        assertTrue(String.valueOf(signals.get(0).getSummaryText()).contains("JAVA_DEEP"));
    }

    @Test
    void smallSampleDoesNotBreach() {
        // 33% > 5%，但 total=3 < min-runs=10
        when(analysisRunRepository.aggregateFallbackStats(any())).thenReturn(Arrays.asList(
                projection("GO_DEEP", 3, 1)));

        List<AlertSignal> signals = rule.collect();

        assertFalse(signals.get(0).isBreach());
        verify(analysisRunRepository, never()).aggregateDegradedReasons(any(), any());
    }

    @Test
    void healthyEngineStaysNormal() {
        when(analysisRunRepository.aggregateFallbackStats(any())).thenReturn(Arrays.asList(
                projection("PHP_SAST", 40, 1)));

        List<AlertSignal> signals = rule.collect();

        assertFalse(signals.get(0).isBreach());
    }

    @Test
    void mixedEnginesAreEvaluatedIndependently() {
        when(analysisRunRepository.aggregateFallbackStats(any())).thenReturn(Arrays.asList(
                projection("JAVA_DEEP", 36, 3),
                projection("NODE_SAST", 20, 0)));
        when(analysisRunRepository.aggregateDegradedReasons(any(), eq("JAVA_DEEP")))
                .thenReturn(Arrays.asList(reason("JAVA_DEEP_COMPAT_FALLBACK", 3)));

        ArgumentCaptor<String> engineCaptor = ArgumentCaptor.forClass(String.class);
        List<AlertSignal> signals = rule.collect();

        assertEquals(2, signals.size());
        assertTrue(signals.get(0).isBreach());
        assertFalse(signals.get(1).isBreach());
        // 明细查询只发生在超阈值的引擎上
        verify(analysisRunRepository).aggregateDegradedReasons(any(), engineCaptor.capture());
        assertEquals("JAVA_DEEP", engineCaptor.getValue());
    }
}
