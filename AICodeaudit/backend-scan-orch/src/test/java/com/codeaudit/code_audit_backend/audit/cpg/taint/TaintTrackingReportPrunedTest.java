package com.codeaudit.code_audit_backend.audit.cpg.taint;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** P1/TODO-147：剪枝键集合的查找语义（qualified 优先、裸键兜底、空集恒 false）。 */
class TaintTrackingReportPrunedTest {

    @Test
    void prunedKeyLookupUsesQualifiedThenBareKey() {
        TaintTrackingReport report = TaintTrackingReport.degraded(null)
                .withPrunedKeys(new HashSet<String>(Arrays.asList("com.foo.Bar.run#30::rule=11")));
        assertTrue(report.isPruned(11L, Collections.singletonList("com.foo.Bar.run#30")),
                "qualified 命中");
        assertTrue(report.isPruned(null, Collections.singletonList("com.foo.Bar.run#30::rule=11")),
                "裸 qualified 键兜底命中");
        assertFalse(report.isPruned(12L, Collections.singletonList("com.foo.Bar.run#30")),
                "ruleId 不符不得命中");
        assertFalse(report.isPruned(11L, Collections.singletonList("com.other.Baz.run#31")));
        assertEquals(1, report.getPrunedCount());
    }

    @Test
    void emptyPrunedSetNeverPrunes() {
        TaintTrackingReport report = TaintTrackingReport.degraded(null);
        assertFalse(report.isPruned(11L, Collections.singletonList("any")));
        assertEquals(0, report.getPrunedCount());
    }

    @Test
    void withPrunedKeysKeepsOtherContent() {
        java.util.Map<String, Boolean> legacy =
                java.util.Collections.singletonMap("k", Boolean.TRUE);
        TaintTrackingReport base = TaintTrackingReport.fromLegacy(legacy);
        TaintTrackingReport withPruned = base.withPrunedKeys(
                new HashSet<String>(Collections.singletonList("p")));
        assertEquals(Boolean.TRUE, withPruned.getLegacyVerdicts().get("k"),
                "剪枝标记不得影响既有判定内容");
        assertEquals(0, base.getPrunedCount(), "原报告不可变");
    }
}
