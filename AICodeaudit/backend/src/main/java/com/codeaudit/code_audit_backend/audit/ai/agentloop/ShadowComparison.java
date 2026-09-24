package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import lombok.extern.slf4j.Slf4j;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * S9/TODO-077 Phase C：影子对照——PI_SHADOW 双跑的契约等价比对。
 * <p>
 * 不比文本等价（LLM 非确定性），比契约等价：schema 合法率（可解析终局）、
 * 链契约通过率（有 chains 且非空）、错误码分布（无新增类别）、时延偏差。
 * 结果记 INFO 日志（前端 TaskMOnitor 可消费）。
 */
@Slf4j
public final class ShadowComparison {

    public static final class ComparisonResult {
        public final boolean schemaBothValid;
        public final boolean errorCodesEqual;
        public final long nativeMs;
        public final long piMs;
        public final String nativeErrorCode;
        public final String piErrorCode;
        public final Map<String, Object> detail;

        ComparisonResult(boolean schemaBothValid, boolean errorCodesEqual,
                         long nativeMs, long piMs, String nativeErrorCode, String piErrorCode,
                         Map<String, Object> detail) {
            this.schemaBothValid = schemaBothValid;
            this.errorCodesEqual = errorCodesEqual;
            this.nativeMs = nativeMs;
            this.piMs = piMs;
            this.nativeErrorCode = nativeErrorCode;
            this.piErrorCode = piErrorCode;
            this.detail = detail;
        }
    }

    private ShadowComparison() {
    }

    /**
     * @param nativeOutcome 主路径（NATIVE 手卷内循环）结果——返回给调用方
     * @param piOutcome     影子路径（AgentGraphRunner）结果——仅用于比对
     */
    public static ComparisonResult compare(NativeAgentOutcome nativeOutcome,
                                           NativeAgentOutcome piOutcome,
                                           long nativeMs, long piMs) {
        Map<String, Object> detail = new LinkedHashMap<String, Object>();

        boolean nativeValid = nativeOutcome != null && nativeOutcome.hasAnswer()
                && nativeOutcome.getParsed() != null && nativeOutcome.getParsed().hasStructuredConclusion();
        boolean piValid = piOutcome != null && piOutcome.hasAnswer()
                && piOutcome.getParsed() != null && piOutcome.getParsed().hasStructuredConclusion();
        detail.put("nativeSchemaValid", Boolean.valueOf(nativeValid));
        detail.put("piSchemaValid", Boolean.valueOf(piValid));

        String nativeError = nativeOutcome != null ? nativeOutcome.getErrorCode() : "NULL_OUTCOME";
        String piError = piOutcome != null ? piOutcome.getErrorCode() : "NULL_OUTCOME";
        boolean errorsEqual = nativeError == null ? piError == null : nativeError.equals(piError);
        detail.put("nativeErrorCode", nativeError);
        detail.put("piErrorCode", piError);

        long latencyDelta = piMs - nativeMs;
        detail.put("nativeMs", Long.valueOf(nativeMs));
        detail.put("piMs", Long.valueOf(piMs));
        detail.put("latencyDeltaMs", Long.valueOf(latencyDelta));

        boolean contractEquivalent = (nativeValid == piValid) && errorsEqual;
        detail.put("contractEquivalent", Boolean.valueOf(contractEquivalent));

        log.info("SHADOW_COMPARISON equivalent={} nativeMs={} piMs={} delta={} "
                        + "nativeSchema={} piSchema={} nativeErr={} piErr={}",
                contractEquivalent, nativeMs, piMs, latencyDelta,
                nativeValid, piValid, nativeError, piError);

        return new ComparisonResult(nativeValid == piValid, errorsEqual,
                nativeMs, piMs, nativeError, piError, detail);
    }

    /** 链契约维度：PI 路径的 chains 处置覆盖率 ≥ NATIVE（不比逐链相等，比覆盖完备）。 */
    public static boolean chainCoverageNotWorse(NativeAgentOutcome nativeOutcome,
                                                NativeAgentOutcome piOutcome) {
        int nativeChains = countChainDispositions(nativeOutcome);
        int piChains = countChainDispositions(piOutcome);
        return piChains >= nativeChains;
    }

    private static int countChainDispositions(NativeAgentOutcome outcome) {
        if (outcome == null || outcome.getParsed() == null) {
            return 0;
        }
        // parsed 不直接暴露 chains——用 answer 文本里 "chains":[ 的存在性做 v1 代理指标
        String answer = outcome.getFullAnswer();
        return answer != null && answer.contains("\"chains\"") ? 1 : 0;
    }
}
