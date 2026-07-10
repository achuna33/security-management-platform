package com.codeaudit.code_audit_backend.audit;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SastCallChainQueryServiceTest {

    @Test
    void normalizeSinkPattern_stripsMethodArgsAndAppendsWildcard() {
        assertEquals("Runtime.getRuntime.*",
                SastCallChainQueryService.normalizeSinkPattern("Runtime.getRuntime().exec"));
    }

    @Test
    void deduplicateAndKeepDeepestRoots_prefersLongerCallerChain() {
        List<Map<String, Object>> raw = new ArrayList<Map<String, Object>>();
        raw.add(row("a->b", "A", "B"));
        raw.add(row("x->a->b", "X", "A", "B"));

        List<Map<String, Object>> kept = SastCallChainQueryService.deduplicateAndKeepDeepestRoots(raw);
        assertEquals(1, kept.size());
        assertEquals("x->a->b", kept.get(0).get("relationship"));
    }

    @Test
    void buildChainKey_usesLogicalIds() {
        Map<String, Object> row = row("a->b", "com.A.foo", "com.B.bar");
        assertEquals("com.A.foo->com.B.bar", SastCallChainQueryService.buildChainKey(row));
    }

    @Test
    void resolveSinkScanLimit_usesAtLeastFiftyAndHonorsHigherLimit() {
        assertEquals(50, SastCallChainQueryService.resolveSinkScanLimit(10));
        assertEquals(120, SastCallChainQueryService.resolveSinkScanLimit(120));
    }

    @Test
    void resolveEffectiveCallChainLimit_prefersPositiveRuleOverride() {
        assertEquals(250, SastCallChainQueryService.resolveEffectiveCallChainLimit(100, 250));
        assertEquals(100, SastCallChainQueryService.resolveEffectiveCallChainLimit(100, null));
        assertEquals(100, SastCallChainQueryService.resolveEffectiveCallChainLimit(100, 0));
        assertEquals(1, SastCallChainQueryService.resolveEffectiveCallChainLimit(0, null));
    }

    @Test
    void isLikelyLimited_detectsSinkAndPathLimitOnlyWhenDiagnosticsAreKnown() {
        assertTrue(SastCallChainQueryService.isLikelyLimited(51, 10, 100, 50));
        assertTrue(SastCallChainQueryService.isLikelyLimited(10, 100, 100, 50));
        assertEquals(false, SastCallChainQueryService.isLikelyLimited(-1, 10, 100, 50));
    }

    private static Map<String, Object> row(String relationship, String... logicalIds) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", relationship);
        String[] vars = relationship.split("->");
        for (int i = 0; i < vars.length; i++) {
            Map<String, Object> props = new HashMap<String, Object>();
            props.put("logicalId", logicalIds[i]);
            props.put("name", "m" + i);
            Map<String, Object> node = new HashMap<String, Object>();
            node.put("properties", props);
            row.put(vars[i], node);
        }
        return row;
    }
}
