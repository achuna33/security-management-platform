package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 可信度口径（2026-09 确认）：
 * confidence = 基础分 + (100 − 基础分) × 完成链路数 / 总链路数；
 * Web 入口基础分 50、ASSUMED 入口 30；任一链贯通确认命中 → 100%。
 */
class TaintConfidencePolicyTest {

    @Test
    void webEntryWithHalfChainsCompletedGives75Percent() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // 4 条链：2 条完成（贯通到链尾）、2 条中断，Web 入口
        recordChains(summaries, 2, 2, 0, false);
        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.75d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void anySinkConfirmedChainOverridesTo100Percent() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // 4 条链：仅 1 条贯通且确认命中 → 直接 100%
        recordChains(summaries, 3, 1, 1, false);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(1.0d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void assumedEntryUsesLowerBase() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // 非 Web 入口（ASSUMED）：4 条链 2 完成 → 30 + 70×0.5 = 65%
        recordChains(summaries, 2, 2, 0, true);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.65d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void noCompletedChainsStaysAtBase() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // Web 入口、全部中断 → 基础分 50%
        recordChains(summaries, 4, 0, 0, false);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.5d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void singleMethodProvenChainConfirmsAt100() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // 单方法链 PROVEN：贯通且确认命中
        ChainTrace proven = new ChainTrace(1L, "app.Demo:run:4", 0);
        proven.setFullyPropagated(true);
        proven.setSinkConfirmed(true);
        proven.setVerdict(FindingVerdict.PROVEN);
        TaintTrackingReport.recordTrace(summaries, proven);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(1.0d), report.lookupConfidence(1L, "app.Demo:run:4"));
    }

    @Test
    void missingTraceReturnsNull() {
        TaintTrackingReport degraded = TaintTrackingReport.degraded("阶段降级");
        assertNull(degraded.lookupConfidence(1L, "app.Demo:entry:4"));

        TaintTrackingReport legacy = TaintTrackingReport.fromLegacy(new HashMap<String, Boolean>());
        assertNull(legacy.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void resolveConfidenceRejectsEmptySummary() {
        assertNull(TaintConfidencePolicy.resolveConfidence(null));
        assertNull(TaintConfidencePolicy.resolveConfidence(new TaintConfidencePolicy.ChainTraceSummary()));
    }

    @Test
    void brokenChainEarnsPartialProgressCredit() {
        // 证据层口径：1 条链 4 跳中传播 2 跳后中断 → 进度 0.5 → 50 + 50×0.5 = 75%
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 4);
        trace.markHopPropagated();
        trace.markHopPropagated();
        trace.markBroken(2);
        trace.setVerdict(FindingVerdict.NOT_REACHABLE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.75d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void engineLimitBreakEarnsGapCreditOnRemainingProgress() {
        // 断因感知（证据层第二步）：4 跳传播 2 跳后因词法失配（引擎局限）中断
        // → 有效进度 0.5 + 剩余 0.5×0.5 = 0.75 → 50 + 50×0.75 = 87.5 → 88%
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 4);
        trace.markHopPropagated();
        trace.markHopPropagated();
        trace.markBroken(2);
        trace.recordBindingCause("LEXICAL_SUFFIX_MISS");
        trace.setVerdict(FindingVerdict.NOT_REACHABLE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.88d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void sanitizerBreakKeepsZeroGapCredit() {
        // 净化截断是安全证据：剩余进度不补偿，维持 75%（与无断因口径一致）
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 4);
        trace.markHopPropagated();
        trace.markHopPropagated();
        trace.markBroken(2);
        trace.recordBindingCause("SANITIZER");
        trace.setVerdict(FindingVerdict.SANITIZED);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.75d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void sanitizerCauseDominatesMixedCauseChain() {
        // 同链混合断因（净化 + 引擎局限）：净化信号优先，剩余进度不给补偿
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 4);
        trace.markHopPropagated();
        trace.markBroken(1);
        trace.recordBindingCause("SANITIZER");
        trace.recordBindingCause("LEXICAL_SUFFIX_MISS");
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        // 进度 0.25、无补偿 → 50 + 50×0.25 = 62.5 → 63%
        assertEquals(Double.valueOf(0.63d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void gapCreditRatioExposedInBreakdownSeparately() {
        // 分解口径：propagationRatio 仅含真实传播（0.5），断因补偿单独记 gapCreditRatio（0.25）
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 4);
        trace.markHopPropagated();
        trace.markHopPropagated();
        trace.markBroken(2);
        trace.recordBindingCause("PARSE_DEGRADED");
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        TaintConfidencePolicy.ScoreBreakdown breakdown =
                report.lookupScoreBreakdown(1L, java.util.Collections.singletonList("app.Demo:entry:4"));
        assertEquals(0.5d, breakdown.getPropagationRatio());
        assertEquals(0.25d, breakdown.getGapCreditRatio());
        assertEquals(0.88d, breakdown.getScore());
        assertEquals(0.25d, breakdown.toMap().get("gapCreditRatio"));
    }

    @Test
    void multiTierSourceKindOverridesTwoTierBase() {
        // 入口层多档：MQ 入口基础分 35（而非两档口径的 50）；1 条贯通未命中链 → 35 + 65×1 = 100？
        // 贯通未确认链按进度 1 计 → 35 + 65 = 100%，符合"完成占比加分"语义
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace mqChain = new ChainTrace(1L, "app.Demo:onMessage:4", 2);
        mqChain.setSourceKind("MQ");
        mqChain.markHopPropagated();
        mqChain.markBroken(1);
        TaintTrackingReport.recordTrace(summaries, mqChain);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        // 进度 1/2 = 0.5 → 35 + 65×0.5 = 67.5 → 68% → 0.68
        assertEquals(Double.valueOf(0.68d), report.lookupConfidence(1L, "app.Demo:onMessage:4"));
    }

    @Test
    void weakestEntryDominatesBaseScore() {
        // 入口层多档（保守口径）：Web 链 + ASSUMED 链混合时取最低基础分 30
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace web = new ChainTrace(1L, "app.Demo:entry:4", 1);
        web.setSourceKind("WEB_REQUEST");
        web.markBroken(0);
        ChainTrace assumed = new ChainTrace(1L, "app.Demo:entry:4", 1);
        assumed.setSourceKind("ASSUMED_ALL_PARAMS");
        assumed.setEntryAssumed(true);
        assumed.markBroken(0);
        TaintTrackingReport.recordTrace(summaries, web);
        TaintTrackingReport.recordTrace(summaries, assumed);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        // base=30，两条链进度均为 0 → 30% → 0.3
        assertEquals(Double.valueOf(0.3d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void scoreBreakdownExposesFactorsConsistentWithScore() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        recordChains(summaries, 2, 2, 0, false);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        TaintConfidencePolicy.ScoreBreakdown breakdown =
                report.lookupScoreBreakdown(1L, java.util.Collections.singletonList("app.Demo:entry:4"));
        assertEquals(0.75d, breakdown.getScore());
        assertEquals(50d, breakdown.getBasePercent());
        assertEquals(0.5d, breakdown.getPropagationRatio());
        assertEquals(false, breakdown.isSinkConfirmed());
        assertEquals(4, breakdown.getTotalChains());
        assertEquals(2, breakdown.getCompletedChains());
        // 分解 score 与查询口径一致；Map 视图携带公式说明
        assertEquals(report.lookupConfidence(1L, "app.Demo:entry:4"), Double.valueOf(breakdown.getScore()));
        assertEquals(0.75d, breakdown.toMap().get("score"));
        assertEquals(true, breakdown.toMap().containsKey("formula"));
    }

    @Test
    void scoreBreakdownReflectsSinkConfirmedOverride() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        recordChains(summaries, 3, 0, 1, false);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        TaintConfidencePolicy.ScoreBreakdown breakdown =
                report.lookupScoreBreakdown(1L, java.util.Collections.singletonList("app.Demo:entry:4"));
        assertEquals(1.0d, breakdown.getScore());
        assertEquals(true, breakdown.isSinkConfirmed());
        assertEquals(1, breakdown.getSinkConfirmedChains());
        assertNull(report.lookupScoreBreakdown(1L,
                java.util.Collections.singletonList("app.Demo:missing:1")));
    }

    /** 录入 total 条链：broken 条中断、其余完成，sinkConfirmed 条贯通确认。 */
    private static void recordChains(Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries,
                                     int broken,
                                     int completedNoHit,
                                     int sinkConfirmed,
                                     boolean entryAssumed) {
        for (int i = 0; i < broken; i++) {
            ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 3);
            trace.setEntryAssumed(entryAssumed);
            trace.markBroken(i);
            trace.setVerdict(FindingVerdict.NOT_REACHABLE);
            TaintTrackingReport.recordTrace(summaries, trace);
        }
        for (int i = 0; i < completedNoHit; i++) {
            ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 3);
            trace.setEntryAssumed(entryAssumed);
            trace.setFullyPropagated(true);
            trace.setVerdict(FindingVerdict.CANDIDATE);
            TaintTrackingReport.recordTrace(summaries, trace);
        }
        for (int i = 0; i < sinkConfirmed; i++) {
            ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 3);
            trace.setEntryAssumed(entryAssumed);
            trace.setFullyPropagated(true);
            trace.setSinkConfirmed(true);
            trace.setVerdict(FindingVerdict.PROVEN);
            TaintTrackingReport.recordTrace(summaries, trace);
        }
    }
}
