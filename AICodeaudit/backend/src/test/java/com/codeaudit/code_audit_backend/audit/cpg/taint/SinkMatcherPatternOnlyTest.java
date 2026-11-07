package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * 零参数 Sink（模式型规则）短路回归测试 —— 对应 tmall 弱随机误报案例
 * （AVUL-SAST-00011060/61：java.util.Random.&lt;init&gt;() 零参数 Sink，
 * verdict 曾随方法内是否存在无关 parseInt 调用在 SANITIZED/NOT_REACHABLE 间摇摆）。
 */
class SinkMatcherPatternOnlyTest {

    private static final String ZERO_ARG_SINK = "java.util.Random.<init>()";
    private static final String ARG_SINK = "java.lang.Runtime.exec(Ljava/lang/String;)";

    @Test
    void zeroArgumentSignatureDetection() {
        assert (TaintSinkSpec.isZeroArgumentSignature(ZERO_ARG_SINK));
        assert (TaintSinkSpec.isZeroArgumentSignature("java.lang.Math.random()"));
        assertFalse(TaintSinkSpec.isZeroArgumentSignature(ARG_SINK));
        assertFalse(TaintSinkSpec.isZeroArgumentSignature(null));
        assertFalse(TaintSinkSpec.isZeroArgumentSignature("noParens"));
        assertFalse(TaintSinkSpec.isZeroArgumentSignature("a.b.c(Ljava/lang/String;)tail"));
    }

    @Test
    void brokenHopAtZeroArgSinkIsCandidateEvenWhenSanitizerIntercepted() {
        // 复现 00011060：污点被 parseInt（通用白名单）截断，但 Sink 零参数，不得判 SANITIZED
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateBrokenHop(false, false, true, ZERO_ARG_SINK);
        assertEquals(FindingVerdict.CANDIDATE, outcome.getVerdict());
        assertEquals(SinkMatcher.PATTERN_ONLY_SINK_REASON, outcome.getReason());
        assertFalse(outcome.isHit());
    }

    @Test
    void brokenHopAtZeroArgSinkIsCandidateWithoutSanitizer() {
        // 复现 00011061：无净化拦截时也不得判 NOT_REACHABLE
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateBrokenHop(false, false, false, ZERO_ARG_SINK);
        assertEquals(FindingVerdict.CANDIDATE, outcome.getVerdict());
    }

    @Test
    void brokenHopAtIntermediateZeroArgMethodKeepsOldSemantics() {
        // 中间跳为零参数方法（如 getInputStream()）时引擎传 null，口径不变
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateBrokenHop(false, false, true, null);
        assertEquals(FindingVerdict.SANITIZED, outcome.getVerdict());
        SinkMatcher.Outcome legacy = SinkMatcher.evaluateBrokenHop(false, false, true);
        assertEquals(FindingVerdict.SANITIZED, legacy.getVerdict());
    }

    @Test
    void brokenHopAtArgSinkUnchanged() {
        SinkMatcher.Outcome sanitized = SinkMatcher.evaluateBrokenHop(false, false, true, ARG_SINK);
        assertEquals(FindingVerdict.SANITIZED, sanitized.getVerdict());
        SinkMatcher.Outcome notReachable = SinkMatcher.evaluateBrokenHop(false, false, false, ARG_SINK);
        assertEquals(FindingVerdict.NOT_REACHABLE, notReachable.getVerdict());
    }

    @Test
    void lastHopZeroArgSinkWithoutTaintedArgsIsCandidate() {
        TaintSinkSpec spec = new TaintSinkSpec(37L,
                "(?:java.util.Random.(?:<init>|nextInt)).*",
                "(?:java.security.SecureRandom)", ZERO_ARG_SINK);
        // G4（2026-11-04 TODO-196）：末跳零实参 + 危险位不含 receiver + 持规格 → UNEXPLOITABLE
        // 终局（载荷无承载位；与 scan-orch ReviewGapFixEngineRegressionTest 同口径——
        // 本测试 746d0490 漏同步导致跨模块构建红，2026-11-05 补齐）
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateLastHop(
                ZERO_ARG_SINK, Collections.<Integer>emptyList(), spec, false, false);
        assertEquals(FindingVerdict.UNEXPLOITABLE, outcome.getVerdict());
        assertEquals(SinkMatcher.UNEXPLOITABLE_ZERO_ARG_REASON, outcome.getReason());
        assertFalse(outcome.isHit());
        // 无规格（语义未知）不猜：维持候选口径（G4 边界）
        SinkMatcher.Outcome noSpec = SinkMatcher.evaluateLastHop(
                ZERO_ARG_SINK, Collections.<Integer>emptyList(), null, false, false);
        assertEquals(FindingVerdict.CANDIDATE, noSpec.getVerdict());
        assertEquals(SinkMatcher.PATTERN_ONLY_SINK_REASON, noSpec.getReason());
        assertFalse(noSpec.isHit());
    }
}
