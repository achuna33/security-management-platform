package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 引擎整合（2026-09）后 Coordinator 固定委托 V2，不再有版本切换。
 */
class TaintTrackingCoordinatorTest {

    @Test
    void diagnoseChainDelegatesToV2Engine() throws Exception {
        StainTrackingEngineV2 v2 = mock(StainTrackingEngineV2.class);
        Map<String, Object> expected = new HashMap<String, Object>();
        expected.put("status", "PASS");
        when(v2.diagnoseChain(7, Arrays.asList("com.demo.A.entry()", "com.demo.B.sink()")))
                .thenReturn(expected);

        TaintTrackingCoordinator coordinator = new TaintTrackingCoordinator(v2);

        Map<String, Object> diagnostics = coordinator.diagnoseChain(
                7, Arrays.asList("com.demo.A.entry()", "com.demo.B.sink()"));

        assertEquals(expected, diagnostics);
        verify(v2).diagnoseChain(7, Arrays.asList("com.demo.A.entry()", "com.demo.B.sink()"));
    }

    @Test
    void parseAndParseDetailedDelegateToV2Engine() throws Exception {
        StainTrackingEngineV2 v2 = mock(StainTrackingEngineV2.class);
        Map<String, Boolean> legacyVerdicts = new HashMap<String, Boolean>();
        legacyVerdicts.put("com.demo.A:entry:10::rule=1", Boolean.TRUE);
        TaintTrackingReport expected = new TaintTrackingReport(
                legacyVerdicts,
                Collections.emptyMap(),
                Collections.<String, String>emptyMap(),
                null);
        Map<Long, List<Map<String, Object>>> relationships = Collections.emptyMap();
        when(v2.parseDetailed(7, relationships)).thenReturn(expected);

        TaintTrackingCoordinator coordinator = new TaintTrackingCoordinator(v2);

        assertSame(expected, coordinator.parseDetailed(7, relationships));
        assertEquals(legacyVerdicts, coordinator.parse(7, relationships));
        // parse() 内部委托 parseDetailed，因此两次入口调用共触发两次引擎调用
        verify(v2, org.mockito.Mockito.times(2)).parseDetailed(7, relationships);
    }
}
