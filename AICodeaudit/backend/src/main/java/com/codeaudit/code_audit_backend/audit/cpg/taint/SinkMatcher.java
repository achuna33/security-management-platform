package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;

import java.util.List;

/**
 * Sink 匹配器（模块层拆分试点：从 StainTrackingEngineV2 抽出的末跳/断跳判定）。
 *
 * <p>把"Sink 是否确认命中 + 最终 verdict + 降级原因"的判定从引擎流转逻辑中剥离，
 * 引擎只负责逐跳流转与证据收集，判定口径集中在此，便于测试与校准。</p>
 */
public final class SinkMatcher {

    private SinkMatcher() {
    }

    /**
     * 模式型短路原因：零参数 Sink（如 Random.&lt;init&gt;()）无危险参数位可污染，
     * 污点命中/净化判定结构性不适用，到达即候选。
     */
    static final String PATTERN_ONLY_SINK_REASON =
            "模式型命中：Sink 为零参数调用，无危险参数位可污染，污点传播/净化判定不适用，按候选处理（需人工确认使用场景）";

    /** 末跳/断跳判定结果：命中标志 + 最终 verdict + 降级原因（可空）。 */
    public static final class Outcome {
        private final boolean hit;
        private final FindingVerdict verdict;
        private final String reason;

        private Outcome(boolean hit, FindingVerdict verdict, String reason) {
            this.hit = hit;
            this.verdict = verdict;
            this.reason = reason;
        }

        public boolean isHit() {
            return hit;
        }

        public FindingVerdict getVerdict() {
            return verdict;
        }

        public String getReason() {
            return reason;
        }
    }

    /**
     * 末跳（污点贯通到 Sink 方法）判定：命中口径 = 规则危险参数位 ∩ 污染实参索引
     * （SQL 族恒要求 arg0；receiver 型 Sink 到达即命中；未知 Sink 默认 arg0）。
     */
    public static Outcome evaluateLastHop(String sinkLogicalId,
                                          List<Integer> taintedArgumentIndices,
                                          TaintSinkSpec sinkSpec,
                                          boolean assumedSource,
                                          boolean incompleteBinding) {
        boolean hit = TaintSinkArgumentPolicy.isConfirmedHit(
                sinkLogicalId, taintedArgumentIndices, sinkSpec.dangerousArgumentIndices(sinkLogicalId));
        if (!hit && TaintSinkSpec.isZeroArgumentSignature(sinkLogicalId)) {
            // 模式型短路：零参数 Sink 不存在可污染的实参位，命中结构性不可能；
            // 链已到达 Sink 即按候选处理，避免 verdict 随方法内无关调用摇摆
            return new Outcome(false, FindingVerdict.CANDIDATE, PATTERN_ONLY_SINK_REASON);
        }
        FindingVerdict verdict = TaintEvidenceVerdictPolicy.resolveFinal(
                hit, assumedSource, incompleteBinding);
        return new Outcome(hit, verdict,
                TaintEvidenceVerdictPolicy.degradationReason(hit, assumedSource, incompleteBinding));
    }

    /**
     * 断跳（污点未流入下一跳）判定：断链若由 sanitizer 截断导致且入口/绑定无降级，
     * 判 SANITIZED（区别于 NOT_REACHABLE），使"被净化"与"不可达"在诊断上可分。
     */
    public static Outcome evaluateBrokenHop(boolean assumedSource,
                                            boolean incompleteBinding,
                                            boolean sanitizerIntercepted) {
        return evaluateBrokenHop(assumedSource, incompleteBinding, sanitizerIntercepted, null);
    }

    /**
     * 断跳判定（带 Sink 上下文）：sinkLogicalId 仅在断跳目标即最终 Sink 时传入，
     * 用于零参数 Sink 的模式型短路；中间跳断链传 null，口径与旧版一致。
     */
    public static Outcome evaluateBrokenHop(boolean assumedSource,
                                            boolean incompleteBinding,
                                            boolean sanitizerIntercepted,
                                            String sinkLogicalId) {
        return evaluateBrokenHop(assumedSource, incompleteBinding, sanitizerIntercepted,
                sinkLogicalId, null);
    }

    /**
     * 断跳判定（断因感知，2026-09-05 整改）：bindingFailCause 为引擎/制品局限类断因时
     * 判 INCONCLUSIVE 而非 NOT_REACHABLE——"证据缺失≠真实不可达"，否定性封顶
     * 只作用于真否定（无断因的断链 = 引擎看见了、污点确实没流过去）。
     */
    public static Outcome evaluateBrokenHop(boolean assumedSource,
                                            boolean incompleteBinding,
                                            boolean sanitizerIntercepted,
                                            String sinkLogicalId,
                                            TaintBindingCause bindingFailCause) {
        if (TaintSinkSpec.isZeroArgumentSignature(sinkLogicalId)) {
            // 模式型短路：Sink 由调用图可达性确认存在（零参数，无实参可污染），
            // 污点断链/净化拦截均不改变结论，统一判候选，消除 SANITIZED/NOT_REACHABLE 摇摆
            return new Outcome(false, FindingVerdict.CANDIDATE, PATTERN_ONLY_SINK_REASON);
        }
        boolean engineLimitBreak = bindingFailCause != null && bindingFailCause.isEngineLimit();
        FindingVerdict verdict = TaintEvidenceVerdictPolicy.resolveFinal(
                false, assumedSource, incompleteBinding, sanitizerIntercepted, bindingFailCause);
        String reason;
        if (verdict == FindingVerdict.SANITIZED) {
            reason = "污点经净化函数清洗，链路在 sanitizer 处中断";
        } else if (verdict == FindingVerdict.INCONCLUSIVE && engineLimitBreak) {
            reason = "引擎/制品证据缺失（" + bindingFailCause.name()
                    + "）：未确认污点流入下一跳，不判定为不可达";
        } else if (assumedSource || incompleteBinding) {
            reason = TaintEvidenceVerdictPolicy.degradationReason(false, assumedSource, incompleteBinding);
        } else {
            reason = "当前调用链跳转未确认污染数据流入下一跳";
        }
        return new Outcome(false, verdict, reason);
    }
}
