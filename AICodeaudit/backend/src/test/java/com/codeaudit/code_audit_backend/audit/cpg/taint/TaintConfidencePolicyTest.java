package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 可信度口径（2026-09-05 整改）：
 * confidence = 基础分 + (100 − 基础分) × Σ(传播进度 + 断因补偿) / 总链路数；
 * 入口按 taxonomy 多档基础分；引擎局限断链判 INCONCLUSIVE（补偿不被否定封顶吞掉）；
 * sink 确认且 PROVEN → 100%；sink 命中非 PROVEN / 未确认封顶 0.9；真否定封顶 0.4。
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
        // Web 入口、全部中断且全部判定不可达 → 公式为基础分 50%，否定性判定封顶 40%
        recordChains(summaries, 4, 0, 0, false);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.4d), report.lookupConfidence(1L, "app.Demo:entry:4"));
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
        // 证据层口径：1 条链 4 跳中传播 2 跳后中断 → 进度 0.5 → 50 + 50×0.5 = 75%，
        // 但 verdict 为不可达（否定性判定）→ 封顶 40%（判定不成立不得展示高可信度）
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

        assertEquals(Double.valueOf(0.4d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void engineLimitBreakEarnsGapCreditOnRemainingProgress() {
        // 断因感知（2026-09-05 整改）：4 跳传播 2 跳后因词法失配（引擎局限）中断，
        // verdict 判 INCONCLUSIVE（证据缺失≠真实不可达，不再被否定封顶吞掉）——
        // → 有效进度 0.5 + 剩余 0.5×0.5 = 0.75 → 50 + 50×0.75 = 87.5 → 88%
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 4);
        trace.markHopPropagated();
        trace.markHopPropagated();
        trace.markBroken(2);
        trace.recordBindingCause("LEXICAL_SUFFIX_MISS");
        trace.setVerdict(FindingVerdict.INCONCLUSIVE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.88d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void missingClassSourceIsEngineLimitAndEarnsCreditWhenWeb() {
        // 2026-09-05 整改：缺类源码（制品/引擎局限）与词法失配同口径——
        // Web 入口中断链记录 MISSING_CLASS_SOURCE 断因后同样享受剩余进度补偿
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 4);
        trace.setSourceKind("WEB_REQUEST");
        trace.markHopPropagated();
        trace.markHopPropagated();
        trace.markBroken(2);
        trace.recordBindingCause("MISSING_CLASS_SOURCE");
        trace.setVerdict(FindingVerdict.INCONCLUSIVE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        // 50 + 50×(0.5 + 0.5×0.5) = 87.5 → 88%
        assertEquals(Double.valueOf(0.88d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void unclassifiedBrokenEntryScoresUnknownBaseNotWebFallback() {
        // 2026-09-05 整改：链路不完整/未执行分析的链入口标 UNKNOWN（基础分 20），
        // 不再按 legacy 两档冒充 Web 入口拿 50 —— 修复"没分析的链比分析的链分数还高"的倒挂
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 2);
        trace.setSourceKind("UNKNOWN");
        trace.recordBindingCause("CHAIN_INCOMPLETE");
        trace.setVerdict(FindingVerdict.INCONCLUSIVE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.2d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void staticVerdictConfidenceIsTheSingleFallbackScale() {
        // 全系统唯一 verdict→可信度兜底刻度（落库兜底与 AI 审计准入兜底共用）：
        // 方向与轨迹口径一致——否定性判定压到否定封顶档，PROVEN 略低于轨迹满分 1.0
        assertEquals(0.95d, TaintConfidencePolicy.staticVerdictConfidence(FindingVerdict.PROVEN), 0.0001d);
        assertEquals(0.45d, TaintConfidencePolicy.staticVerdictConfidence(FindingVerdict.CANDIDATE), 0.0001d);
        assertEquals(0.3d, TaintConfidencePolicy.staticVerdictConfidence(FindingVerdict.INCONCLUSIVE), 0.0001d);
        assertEquals(0.4d, TaintConfidencePolicy.staticVerdictConfidence(FindingVerdict.SANITIZED), 0.0001d);
        assertEquals(0.4d, TaintConfidencePolicy.staticVerdictConfidence(FindingVerdict.NOT_REACHABLE), 0.0001d);
        assertEquals(0.5d, TaintConfidencePolicy.staticVerdictConfidence(null), 0.0001d);
    }

    @Test
    void nonProvenSinkConfirmedChainCapsBelowOne() {
        // 2026-09-05 整改：sink 命中但 verdict 被 assumed/不完整绑定拖成 CANDIDATE →
        // 封顶 0.9（100% 只留给权威确认），消除"CANDIDATE·100%"层间矛盾
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 2);
        trace.setEntryAssumed(true);
        trace.setFullyPropagated(true);
        trace.setSinkConfirmed(true);
        trace.setVerdict(FindingVerdict.CANDIDATE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.9d), report.lookupConfidence(1L, "app.Demo:entry:4"));
        // 单链口径同档封顶
        assertEquals(Double.valueOf(0.9d), TaintConfidencePolicy.resolveChainConfidence(trace));
    }

    @Test
    void nonWebEntryGetsNoGapCredit() {
        // 2026-09-05 口径：非 Web 入口（UNKNOWN/RPC/MQ/定时任务/ASSUMED）不享受引擎局限断因补偿。
        // 00011073 场景：线程任务入口 hop 0 即断（词法失配）→ 只按真实进度计分 20 + 80×0 = 0.20
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:run:4", 4);
        trace.setSourceKind("UNKNOWN");
        trace.markBroken(0);
        trace.recordBindingCause("LEXICAL_SUFFIX_MISS");
        trace.setVerdict(FindingVerdict.NOT_REACHABLE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.2d), report.lookupConfidence(1L, "app.Demo:run:4"));
        TaintConfidencePolicy.ScoreBreakdown breakdown = report.lookupScoreBreakdown(
                1L, java.util.Collections.singletonList("app.Demo:run:4"));
        assertEquals(0d, breakdown.getGapCreditRatio());
    }

    @Test
    void fileUploadEntryKeepsGapCredit() {
        // 文件上传属于 HTTP 外部输入入口，与 Web 请求同享断因补偿
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:upload:4", 4);
        trace.setSourceKind("FILE_UPLOAD");
        trace.markHopPropagated();
        trace.markHopPropagated();
        trace.markBroken(2);
        trace.recordBindingCause("LEXICAL_SUFFIX_MISS");
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        // 45 + 55×(0.5 + 0.5×0.5) = 45 + 41.25 = 86.25 → 86%
        assertEquals(Double.valueOf(0.86d), report.lookupConfidence(1L, "app.Demo:upload:4"));
    }

    @Test
    void sanitizerBreakKeepsZeroGapCredit() {
        // 净化截断是安全证据：剩余进度不补偿（公式得 75%）；
        // verdict 为已净化（否定性判定）→ 封顶 40%（该路径判定不成立，不得展示高可信度）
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

        assertEquals(Double.valueOf(0.4d), report.lookupConfidence(1L, "app.Demo:entry:4"));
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

    @Test
    void mergeKeepsPerChainSnapshotsForPathLevelDisplay() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // 3 条链：1 断链（断于第 2 跳）+ 1 走通未确认 + 1 sink 确认
        recordChains(summaries, 1, 1, 1, false);
        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        java.util.List<Map<String, Object>> chains = report.lookupChainSnapshots(
                1L, java.util.Collections.singletonList("app.Demo:entry:4"));

        assertEquals(3, chains.size());
        long sinkConfirmed = chains.stream()
                .filter(chain -> Boolean.TRUE.equals(chain.get("sinkConfirmed"))).count();
        assertEquals(1, sinkConfirmed);
        long broken = chains.stream()
                .filter(chain -> chain.get("brokenHopIndex") != null).count();
        assertEquals(1, broken);
        // 快照带判定与传播进度，供前端状态徽章使用
        Map<String, Object> confirmed = chains.stream()
                .filter(chain -> Boolean.TRUE.equals(chain.get("sinkConfirmed")))
                .findFirst().orElseThrow(AssertionError::new);
        assertEquals("PROVEN", confirmed.get("verdict"));
        assertEquals(1.0d, (Double) confirmed.get("propagatedFraction"), 0.0001d);
        // 单链置信度：sink 确认 → 1.0
        assertEquals(1.0d, (Double) confirmed.get("confidence"), 0.0001d);
        // 断链（Web 入口、无断因、零进度）公式得 50%，verdict 不可达 → 否定性判定封顶 40%
        Map<String, Object> brokenChain = chains.stream()
                .filter(chain -> chain.get("brokenHopIndex") != null)
                .findFirst().orElseThrow(AssertionError::new);
        assertEquals(0.4d, (Double) brokenChain.get("confidence"), 0.0001d);
    }

    @Test
    void fullyPropagatedButUnconfirmedNegativeChainIsCapped() {
        // 00008167 场景：Web 入口贯通到 sink 方法但危险参数位未确认 → NOT_REACHABLE，
        // 传播完整度满分也不能展示 100%——否定性判定封顶 40%
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:doGet:31", 1);
        trace.setSourceKind("WEB_REQUEST");
        trace.setFullyPropagated(true);
        trace.setVerdict(FindingVerdict.NOT_REACHABLE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.4d), report.lookupConfidence(1L, "app.Demo:doGet:31"));
        TaintConfidencePolicy.ScoreBreakdown breakdown = report.lookupScoreBreakdown(
                1L, java.util.Collections.singletonList("app.Demo:doGet:31"));
        assertEquals(0.4d, breakdown.getScore());
        assertEquals(1.0d, breakdown.getPropagationRatio());
        assertEquals(false, breakdown.isSinkConfirmed());
    }

    @Test
    void unconfirmedNonNegativeChainCapsBelowFullScore() {
        // sink 未确认的非否定性判定（候选/证据不足）：保留进度计分但封顶 90%——100% 只留给 sink 确认
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        ChainTrace trace = new ChainTrace(1L, "app.Demo:entry:4", 2);
        trace.setSourceKind("WEB_REQUEST");
        trace.setFullyPropagated(true);
        trace.setVerdict(FindingVerdict.CANDIDATE);
        TaintTrackingReport.recordTrace(summaries, trace);

        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        assertEquals(Double.valueOf(0.9d), report.lookupConfidence(1L, "app.Demo:entry:4"));
    }

    @Test
    void snapshotsAreCappedWhileStatsStayComplete() {
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        // 12 条断链：快照只保留前 10 条，统计量仍覆盖全部 12 条
        recordChains(summaries, 12, 0, 0, false);
        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<>(), new HashMap<String, String>(),
                summaries, null);

        java.util.List<Map<String, Object>> chains = report.lookupChainSnapshots(
                1L, java.util.Collections.singletonList("app.Demo:entry:4"));
        assertEquals(10, chains.size());
        TaintConfidencePolicy.ScoreBreakdown breakdown = report.lookupScoreBreakdown(
                1L, java.util.Collections.singletonList("app.Demo:entry:4"));
        assertEquals(12, breakdown.getTotalChains());
    }
}
