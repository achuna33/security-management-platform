package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** EvidenceAggregator：verdict 落账与链轨迹镜像必须成对发生。 */
class EvidenceAggregatorTest {

    @Test
    void settleWritesReportMapsAndMirrorsTraceVerdict() {
        Map<String, Boolean> legacy = new ConcurrentHashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new ConcurrentHashMap<String, FindingVerdict>();
        Map<String, String> reasons = new ConcurrentHashMap<String, String>();
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        EvidenceAggregator aggregator = new EvidenceAggregator(legacy, verdicts, reasons, summaries);

        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 3);
        aggregator.settle(1L, "app.Demo:entry:4", trace,
                FindingVerdict.INCONCLUSIVE, "调用链存在缺失节点");

        String qualified = TaintFindingKeys.qualified(1L, "app.Demo:entry:4");
        assertEquals(FindingVerdict.INCONCLUSIVE, verdicts.get(qualified));
        assertEquals("调用链存在缺失节点", reasons.get(qualified));
        // INCONCLUSIVE 无 legacy 投影
        assertNull(legacy.get(qualified));
        // trace 镜像判定（评分证据层消费 trace，不再反向依赖 verdict map）
        assertEquals(FindingVerdict.INCONCLUSIVE, trace.getVerdict());

        aggregator.recordTrace(trace);
        assertTrue(summaries.containsKey(qualified));
        assertEquals(1, summaries.get(qualified).getTotalChains());
    }

    @Test
    void settleWithOutcomeUsesMatcherVerdictAndReason() {
        Map<String, Boolean> legacy = new ConcurrentHashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new ConcurrentHashMap<String, FindingVerdict>();
        Map<String, String> reasons = new ConcurrentHashMap<String, String>();
        EvidenceAggregator aggregator = new EvidenceAggregator(legacy, verdicts, reasons,
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>());

        ChainTrace trace = new ChainTrace(2L, "app.Demo:run:9", 1);
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateBrokenHop(false, false, true);
        aggregator.settle(2L, "app.Demo:run:9", trace, outcome);

        String qualified = TaintFindingKeys.qualified(2L, "app.Demo:run:9");
        assertEquals(outcome.getVerdict(), verdicts.get(qualified));
        assertEquals(outcome.getVerdict(), trace.getVerdict());
        assertEquals(outcome.isHit() ? Boolean.TRUE : Boolean.FALSE, legacy.get(qualified));

        // null outcome 兜底为 INCONCLUSIVE，不抛异常
        aggregator.settle(2L, "app.Demo:other:1", null, (SinkMatcher.Outcome) null);
        assertEquals(FindingVerdict.INCONCLUSIVE,
                verdicts.get(TaintFindingKeys.qualified(2L, "app.Demo:other:1")));
    }

    @Test
    void settleDoesNotClobberStrongerExistingVerdict() {
        Map<String, Boolean> legacy = new ConcurrentHashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new ConcurrentHashMap<String, FindingVerdict>();
        Map<String, String> reasons = new ConcurrentHashMap<String, String>();
        EvidenceAggregator aggregator = new EvidenceAggregator(legacy, verdicts, reasons,
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>());

        aggregator.settle(3L, "app.Demo:entry:4", null, FindingVerdict.PROVEN, null);
        aggregator.settle(3L, "app.Demo:entry:4", null, FindingVerdict.INCONCLUSIVE, "另一条链降级");

        // 合并口径沿用 TaintTrackingReport.record：PROVEN 强度最高，不被 INCONCLUSIVE 覆盖
        assertEquals(FindingVerdict.PROVEN,
                verdicts.get(TaintFindingKeys.qualified(3L, "app.Demo:entry:4")));
        assertEquals(Boolean.TRUE, legacy.get(TaintFindingKeys.qualified(3L, "app.Demo:entry:4")));
    }
}
