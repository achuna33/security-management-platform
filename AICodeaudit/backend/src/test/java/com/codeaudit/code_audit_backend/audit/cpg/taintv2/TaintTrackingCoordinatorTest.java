package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.cpg.StainTrackingEngine;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TaintTrackingCoordinatorTest {

    @Test
    void diagnoseChainReturnsUnsupportedForV1() throws Exception {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setVersion("v1");
        TaintTrackingCoordinator coordinator = new TaintTrackingCoordinator(
                properties,
                mock(StainTrackingEngine.class),
                mock(StainTrackingEngineV2.class));

        Map<String, Object> diagnostics = coordinator.diagnoseChain(
                1, Arrays.asList("com.demo.A.entry()", "com.demo.B.sink()"));

        assertEquals("UNSUPPORTED_VERSION", diagnostics.get("status"));
        assertEquals("V1", diagnostics.get("version"));
    }

    @Test
    void diagnoseChainDelegatesToV2Engine() throws Exception {
        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setVersion("v2");
        StainTrackingEngineV2 v2 = mock(StainTrackingEngineV2.class);
        Map<String, Object> expected = new HashMap<String, Object>();
        expected.put("status", "PASS");
        when(v2.diagnoseChain(7, Arrays.asList("com.demo.A.entry()", "com.demo.B.sink()")))
                .thenReturn(expected);

        TaintTrackingCoordinator coordinator = new TaintTrackingCoordinator(
                properties,
                mock(StainTrackingEngine.class),
                v2);

        Map<String, Object> diagnostics = coordinator.diagnoseChain(
                7, Arrays.asList("com.demo.A.entry()", "com.demo.B.sink()"));

        assertEquals(expected, diagnostics);
        verify(v2).diagnoseChain(7, Arrays.asList("com.demo.A.entry()", "com.demo.B.sink()"));
    }
}
