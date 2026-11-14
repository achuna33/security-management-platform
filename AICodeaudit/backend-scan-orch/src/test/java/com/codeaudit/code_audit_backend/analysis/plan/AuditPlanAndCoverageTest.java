package com.codeaudit.code_audit_backend.analysis.plan;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S6/TODO-074 计划合成（去重归并/mandatory 传染/截断护栏/幂等/INV-1 INV-2）
 * + S7/TODO-075 riskScore 分层与覆盖台账（mandatory 不降档、跳过带原因、完整性、预算护栏）。
 */
class AuditPlanAndCoverageTest {

    // ------------------------------------------------------------------
    // S6 计划合成
    // ------------------------------------------------------------------

    @Test
    void 合成_去重归并多源并记_mandatory传染() {
        AuditPlanUnit sast = AuditPlanUnit.of("src/Pay.java", AuditPlanOrigin.SAST_FINDING, 0.9,
                Arrays.asList("finding:17"));
        AuditPlanUnit entry = AuditPlanUnit.of("src/Pay.java", AuditPlanOrigin.ENTRYPOINT, 0.7,
                Arrays.asList("entry:/api/pay"));
        AuditPlanUnit diff = AuditPlanUnit.of("src/Util.java", AuditPlanOrigin.INCREMENTAL_DIFF, 0.3, null);
        AuditPlanUnit heuristic = AuditPlanUnit.of("src/Util.java", AuditPlanOrigin.HIGH_RISK_HEURISTIC, 0.8, null);

        AuditPlan plan = AuditPlanSynthesizer.synthesize(7L, "defect_audit", "STRUCTURED",
                Arrays.asList(sast, entry, diff, heuristic), 3000);
        assertEquals(2, plan.getUnits().size());
        // INV-2：两类单元携带四类来源（SAST+入口 / diff+启发式）
        assertEquals(4, plan.originTypeCount());
        assertFalse(plan.isTruncated());
        // Pay 单元双源并记、mandatory 传染、priority 取最大
        AuditPlanUnit pay = plan.getUnits().get(0);
        assertEquals("src/Pay.java", pay.getUnitKey());
        assertTrue(pay.isMandatory());
        assertEquals(2, pay.getOrigins().size());
        assertEquals(0.9, pay.getPriority(), 1e-9);
        // Util 单元：DIFF 被 HIGH_RISK 覆盖为 DEEP 建议且非 mandatory
        AuditPlanUnit util = plan.getUnits().get(1);
        assertFalse(util.isMandatory());
        assertEquals(AuditPlanUnit.DepthSuggestion.DEEP, util.getDepthSuggestion());
        // INV-1 速率：初始 0（SAST 单元未处置）
        assertEquals(0.0, plan.mandatoryDispositionRate());
    }

    @Test
    void 合成_截断护栏mandatory不被挤出_幂等() {
        List<AuditPlanUnit> sources = new ArrayList<AuditPlanUnit>();
        sources.add(AuditPlanUnit.of("mandatory-1", AuditPlanOrigin.SAST_FINDING, 0.1, null));
        for (int i = 0; i < 10; i++) {
            sources.add(AuditPlanUnit.of("unit-" + i, AuditPlanOrigin.HIGH_RISK_HEURISTIC, 0.5, null));
        }
        AuditPlan plan = AuditPlanSynthesizer.synthesize(1L, "s", "STRUCTURED", sources, 5);
        assertEquals(5, plan.getUnits().size());
        assertEquals(11, plan.getTotalBeforeCap());
        assertTrue(plan.isTruncated());
        assertEquals("mandatory-1", plan.getUnits().get(0).getUnitKey());

        // 幂等：同输入重合成 unitKey 稳定且顺序一致
        AuditPlan again = AuditPlanSynthesizer.synthesize(1L, "s", "STRUCTURED", sources, 5);
        for (int i = 0; i < 5; i++) {
            assertEquals(plan.getUnits().get(i).getUnitKey(), again.getUnits().get(i).getUnitKey());
        }
    }

    @Test
    void INV2_SAST_ONLY兼容模式单源仍成立_结构模式多源达标() {
        List<AuditPlanUnit> onlySast = Arrays.asList(
                AuditPlanUnit.of("a", AuditPlanOrigin.SAST_FINDING, 0.5, null));
        assertEquals(1, AuditPlanSynthesizer.synthesize(1L, "s", "SAST_ONLY", onlySast, 100).originTypeCount());
    }

    // ------------------------------------------------------------------
    // S7 分层与台账
    // ------------------------------------------------------------------

    @Test
    void 分层_mandatory恒DEEP_diff默认DIFF_ONLY_阈值生效() {
        RiskScorePolicy policy = new RiskScorePolicy(0.6, 0.3, RiskScorePolicy.Weights.defaults());
        RiskScorePolicy.Factors high = RiskScorePolicy.Factors.builder()
                .sastSeverity(0.9).entryExposure(0.8).churn(0.2).keywordHits(0.2).build();
        assertEquals(AuditPlanUnit.DepthSuggestion.DEEP, policy.decideDepth(policy.score(high), false, false));

        RiskScorePolicy.Factors low = RiskScorePolicy.Factors.builder().build();
        assertEquals(AuditPlanUnit.DepthSuggestion.SAMPLE, policy.decideDepth(policy.score(low), false, false));

        assertEquals(AuditPlanUnit.DepthSuggestion.DEEP,
                policy.decideDepth(0.0, true, true)); // mandatory 压过 diff
        assertEquals(AuditPlanUnit.DepthSuggestion.DIFF_ONLY,
                policy.decideDepth(0.99, false, true));
        // 可解释：四因子分解落库
        assertTrue(policy.explain(high, policy.score(high),
                AuditPlanUnit.DepthSuggestion.DEEP).containsKey("factors.entryExposure"));
    }

    @Test
    void 台账_三时点记账_跳过带原因_完整性验收() {
        CoverageLedger ledger = new CoverageLedger();
        ledger.recordDispatch("u1", true, AuditPlanUnit.DepthSuggestion.DEEP);
        ledger.recordAudited("u1", 1000, 500, 2, 3, 1200);
        ledger.recordSkipped("u2", false, CoverageLedger.SkipReason.BUDGET_SAMPLE_UNSELECTED);
        ledger.recordDispatch("u3", false, AuditPlanUnit.DepthSuggestion.SAMPLE);

        assertEquals(2.0 / 3, ledger.coverageRate(), 1e-9);
        assertEquals(1, ledger.countBySkipReason(CoverageLedger.SkipReason.BUDGET_SAMPLE_UNSELECTED));
        // u3 已派发未终态 → 不完整（派发无终态即「审过」是不可证伪的）
        assertFalse(ledger.isCompleteOver(Arrays.asList("u1", "u2", "u3")));
        ledger.recordAudited("u3", 200, 100, 1, 0, 300);
        assertEquals(1.0, ledger.coverageRate(), 1e-9);
        assertTrue(ledger.isCompleteOver(Arrays.asList("u1", "u2", "u3")));
        assertFalse(ledger.isCompleteOver(Arrays.asList("u1", "u4"))); // 无条目即不完整
    }

    @Test
    void 台账_非强制跳过不抛版与汇总访问器() {
        CoverageLedger ledger = new CoverageLedger();
        // mandatory 不进 SKIPPED（守门负责响亮），不抛
        ledger.recordSkippedIfNonMandatory("m1", true, CoverageLedger.SkipReason.ENGINE_ERROR);
        org.junit.jupiter.api.Assertions.assertTrue(ledger.skipReasonSummary().isEmpty());
        ledger.recordSkippedIfNonMandatory("u1", false, CoverageLedger.SkipReason.ENGINE_ERROR);
        ledger.recordSkippedIfNonMandatory("u2", false, CoverageLedger.SkipReason.CONTEXT_OVERFLOW);
        ledger.recordAudited("u3", 0, 0, 2, 0, 300);
        org.junit.jupiter.api.Assertions.assertEquals(Integer.valueOf(1),
                ledger.skipReasonSummary().get("ENGINE_ERROR"));
        org.junit.jupiter.api.Assertions.assertEquals(Integer.valueOf(1),
                ledger.skipReasonSummary().get("CONTEXT_OVERFLOW"));
        org.junit.jupiter.api.Assertions.assertEquals(Long.valueOf(2L),
                ledger.costSummary().get("llmCalls"));
        org.junit.jupiter.api.Assertions.assertEquals(Long.valueOf(300L),
                ledger.costSummary().get("durationMs"));
    }

    @Test
    void 台账_mandatory不可跳过_预算不降档() {
        CoverageLedger ledger = new CoverageLedger();
        ledger.setBatchTokenBudget(100);
        ledger.recordAudited("u1", 60, 60, 1, 0, 100); // 已用 120 > 预算 100
        assertTrue(ledger.budgetExhausted("u2", false));
        assertFalse(ledger.budgetExhausted("u1", true)); // mandatory 永不因预算停止
        assertThrows(IllegalStateException.class,
                () -> ledger.recordSkipped("u1", true, CoverageLedger.SkipReason.BUDGET_SAMPLE_UNSELECTED));
        ledger.recordSkipped("u2", false, CoverageLedger.SkipReason.BUDGET_SAMPLE_UNSELECTED);
    }

    /**
     * 2026-11 回归：批量派发多 worker 并发记账（8 线程同刻互踩 dispatch/audited/skipped
     * + 费用熔断短路路径），裸 ArrayList 曾抛 CME（message=null）打断 markUnit 推进、
     * INV-1 守门误杀整批。并发记账后：零异常、条目数恰等于单元数（无重复建账）。
     */
    @Test
    void 台账_多worker并发记账_零异常无重复条目() throws Exception {
        CoverageLedger ledger = new CoverageLedger();
        int threads = 8;
        int units = 300;
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(threads);
        java.util.concurrent.CountDownLatch startGate = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch doneGate = new java.util.concurrent.CountDownLatch(threads);
        java.util.Queue<Throwable> failures = new java.util.concurrent.ConcurrentLinkedQueue<Throwable>();
        for (int t = 0; t < threads; t++) {
            final int worker = t;
            pool.execute(() -> {
                try {
                    startGate.await();
                    for (int i = 0; i < units; i++) {
                        String unitKey = "vuln:" + i;
                        // 派发时点记账（熔断/正常派发两路都走 recordDispatch）
                        ledger.recordDispatch(unitKey, true, AuditPlanUnit.DepthSuggestion.DEEP);
                        // 终态记账交错：偶数单元审计完成，奇数单元非强制跳过
                        if (i % 2 == 0) {
                            ledger.recordAudited(unitKey, 100, 50, 1, 0, 200);
                        } else {
                            ledger.recordSkippedIfNonMandatory(unitKey, false,
                                    CoverageLedger.SkipReason.SCOPE_BUDGET);
                        }
                        // 熔断短路场景同时有汇总读（budgetTrip 后并发读护栏）
                        ledger.budgetExhausted(unitKey, false);
                    }
                } catch (Throwable failure) {
                    failures.add(failure);
                } finally {
                    doneGate.countDown();
                }
            });
        }
        startGate.countDown();
        assertTrue(doneGate.await(30, java.util.concurrent.TimeUnit.SECONDS));
        pool.shutdownNow();
        // 零异常：CME/NPE 任一出现即回归失败
        assertTrue(failures.isEmpty(), () -> "并发记账出现异常: " + failures.peek());
        // 无重复条目：并发 computeIfAbsent 恰好每 unitKey 一条（旧 find-then-add 可重复）
        assertEquals(units, ledger.getEntries().size());
        assertEquals(1.0, ledger.coverageRate(), 1e-9);
    }
}
