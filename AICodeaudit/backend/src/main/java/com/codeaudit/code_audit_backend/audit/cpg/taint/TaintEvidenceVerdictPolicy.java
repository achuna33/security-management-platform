package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;

/** Prevents heuristic source or argument-binding fallbacks from becoming authoritative verdicts. */
public final class TaintEvidenceVerdictPolicy {

    private TaintEvidenceVerdictPolicy() {
    }

    public static FindingVerdict resolveFinal(boolean sinkArgumentHit,
                                              boolean assumedSource,
                                              boolean incompleteBinding) {
        return resolveFinal(sinkArgumentHit, assumedSource, incompleteBinding, false);
    }

    /**
     * 证据层扩展：sanitizerIntercepted 表示链内有污点流被净化函数截断。
     * 未确认命中但确被净化 → SANITIZED（区别于"不可达"，多跳路径由此复活 SANITIZED 维度）。
     */
    public static FindingVerdict resolveFinal(boolean sinkArgumentHit,
                                              boolean assumedSource,
                                              boolean incompleteBinding,
                                              boolean sanitizerIntercepted) {
        if (sinkArgumentHit) {
            return assumedSource || incompleteBinding
                    ? FindingVerdict.CANDIDATE
                    : FindingVerdict.PROVEN;
        }
        if (sanitizerIntercepted && !assumedSource && !incompleteBinding) {
            return FindingVerdict.SANITIZED;
        }
        return assumedSource || incompleteBinding
                ? FindingVerdict.INCONCLUSIVE
                : FindingVerdict.NOT_REACHABLE;
    }

    public static String degradationReason(boolean sinkArgumentHit,
                                           boolean assumedSource,
                                           boolean incompleteBinding) {
        if (!assumedSource && !incompleteBinding) {
            return sinkArgumentHit ? null : "到达 Sink 方法但未确认污染参数进入危险参数位";
        }
        StringBuilder reason = new StringBuilder();
        if (assumedSource) {
            reason.append("ASSUMED_SOURCE_ALL_PARAMS");
        }
        if (incompleteBinding) {
            if (reason.length() > 0) {
                reason.append(',');
            }
            reason.append("CROSS_HOP_ARGUMENT_BINDING_INCOMPLETE");
        }
        return reason.toString();
    }
}
