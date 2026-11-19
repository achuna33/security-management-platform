package com.codeaudit.code_audit_backend.analysis.chain.dedup;

import com.codeaudit.code_audit_backend.analysis.benchmark.BenchmarkMetrics;
import com.codeaudit.code_audit_backend.analysis.benchmark.BenchmarkMetrics.ModeRun;
import com.codeaudit.code_audit_backend.analysis.benchmark.BenchmarkMetrics.SeedResult;
import com.codeaudit.code_audit_backend.analysis.benchmark.BenchmarkMetrics.Summary;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * S8/TODO-076：提交去重判定（NEW/VARIANT_OF/DUPLICATE、变体界、疑似刷报）
 * + 基准指标核（总体与规则外召回、误报率、超集合规、边际成本、负增量如实落档）。
 */
class SubmitDedupAndBenchmarkTest {

    private static SubmitDedupDecider.ProposedFinding proposal(String chainId, String fingerprint,
                                                               String note) {
        return new SubmitDedupDecider.ProposedFinding(chainId, fingerprint, note);
    }

    @Test
    void 去重_指纹全等DUPLICATE_同链无说明DUPLICATE() {
        SubmitDedupDecider decider = new SubmitDedupDecider(3);
        decider.registerKnown("known-1", "chain-a", "fp-1");
        assertEquals(SubmitDedupDecider.Verdict.DUPLICATE,
                decider.decide(proposal("chain-x", "fp-1", null)).getVerdict());
        assertEquals(SubmitDedupDecider.Verdict.DUPLICATE,
                decider.decide(proposal("chain-a", "fp-9", null)).getVerdict());
    }

    @Test
    void 去重_同链带差异说明VARIANT_OF_超界转DUPLICATE() {
        SubmitDedupDecider decider = new SubmitDedupDecider(2);
        decider.registerKnown("known-1", "chain-a", null);

        SubmitDedupDecider.Decision first = decider
                .decide(proposal("chain-a", "fp-new", "入口不同：/api/admin"));
        assertEquals(SubmitDedupDecider.Verdict.VARIANT_OF, first.getVerdict());
        assertEquals("known-1", first.getMatchedKnownId());
        decider.accept(proposal("chain-a", "fp-new", null), "llm-1");

        // 第二个变体仍 VARIANT_OF，接受后达界
        assertEquals(SubmitDedupDecider.Verdict.VARIANT_OF,
                decider.decide(proposal("chain-a", "fp-new2", "链中段不同边")).getVerdict());
        decider.accept(proposal("chain-a", "fp-new2", null), "llm-2");
        // 第三个变体：超界 → 疑似刷报，DUPLICATE
        SubmitDedupDecider.Decision third = decider
                .decide(proposal("chain-a", "fp-new3", "又一变体"));
        assertEquals(SubmitDedupDecider.Verdict.DUPLICATE, third.getVerdict());
    }

    @Test
    void 去重_全新链NEW() {
        SubmitDedupDecider decider = new SubmitDedupDecider(3);
        decider.registerKnown("known-1", "chain-a", "fp-1");
        SubmitDedupDecider.Decision decision = decider.decide(proposal("chain-b", "fp-2", null));
        assertEquals(SubmitDedupDecider.Verdict.NEW, decision.getVerdict());
    }

    // ------------------------------------------------------------------
    // 基准指标核
    // ------------------------------------------------------------------

    private static SeedResult seed(String id, boolean beyond, boolean found) {
        SeedResult s = new SeedResult();
        s.setSeedId(id);
        s.setBeyondSastRules(beyond);
        s.setFound(found);
        s.setTruePositive(found);
        s.setVulnerable(true);
        return s;
    }

    @Test
    void 指标_四组口径与召回增量() {
        ModeRun gatekeeper = new ModeRun();
        gatekeeper.setMode("GATEKEEPER");
        gatekeeper.getSeedResults().add(seed("t1", false, true));
        gatekeeper.getSeedResults().add(seed("t2", false, false));
        // 规则外类别 3 个，守门人模式全漏（召回 0——SAST 命中不到这些点）
        gatekeeper.getSeedResults().add(seed("b1", true, false));
        gatekeeper.getSeedResults().add(seed("b2", true, false));
        gatekeeper.getSeedResults().add(seed("b3", true, false));
        gatekeeper.setTokensIn(10_000);
        gatekeeper.setTokensOut(5_000);
        gatekeeper.setSupersetChecks(2);
        gatekeeper.setSupersetPassed(2);
        gatekeeper.setTotalFindings(2);
        gatekeeper.setFalsePositives(0);

        ModeRun roam = new ModeRun();
        roam.setMode("PLAN_ROAM");
        roam.getSeedResults().add(seed("t1", false, true));
        roam.getSeedResults().add(seed("t2", false, true));
        roam.getSeedResults().add(seed("b1", true, true));
        roam.getSeedResults().add(seed("b2", true, false));
        roam.getSeedResults().add(seed("b3", true, true));
        roam.setTokensIn(40_000);
        roam.setTokensOut(20_000);
        roam.setSupersetChecks(2);
        roam.setSupersetPassed(2);
        roam.setTotalFindings(6);
        roam.setFalsePositives(1);
        roam.setTruePositiveFindings(5);

        Summary gk = BenchmarkMetrics.summarize(gatekeeper);
        Summary pr = BenchmarkMetrics.summarize(roam);

        assertEquals(0.2, gk.getOverallRecall(), 1e-9);
        assertEquals(0.0, gk.getBeyondRuleRecall(), 1e-9);
        assertEquals(0.8, pr.getOverallRecall(), 1e-9);
        assertEquals(2.0 / 3, pr.getBeyondRuleRecall(), 1e-9);
        assertNull(pr.getFalsePositiveRate());
        assertEquals(5.0 / 6, pr.getPrecision(), 1e-9);
        assertEquals(1.0, pr.getSupersetComplianceRate(), 1e-9);

        // G5 结论数字：召回增量 0.6（其中规则外 0.667），边际成本如实可算
        assertEquals(0.6, BenchmarkMetrics.recallDelta(pr, gk), 1e-9);
        assertEquals(2.0 / 3, BenchmarkMetrics.beyondRuleRecallDelta(pr, gk), 1e-9);
        assertEquals(60_000L, pr.getTokens());
        assertEquals(60_000 / 0.8, pr.getTokensPerRecall(), 1e-9);
    }

    @Test
    void 指标_负增量如实落档() {
        Summary gk = BenchmarkMetrics.summarize(new ModeRun());
        Summary pr = BenchmarkMetrics.summarize(new ModeRun());
        assertNull(BenchmarkMetrics.recallDelta(pr, gk));
        assertNull(BenchmarkMetrics.summarize(null).getOverallRecall());
        assertNull(BenchmarkMetrics.summarize(null).getSupersetComplianceRate());
    }
}
