package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * S7/TODO-075：riskScore → 深度档位策略（KD9 成本分层）。
 * 四因子：SAST 严重度 + 入口曝光 + 变更频率 + 关键词命中，权重可配、理由落库可解释。
 * 硬规则：mandatory 单元恒 DEEP（INV-1 处置义务优先于预算）；增量 diff 单元 DIFF_ONLY。
 */
public final class RiskScorePolicy {

    @Data
    @Builder
    public static class Factors {
        /** SAST 最高严重度归一分值（0~1；无 finding 为 0）。 */
        private double sastSeverity;
        /** 入口族数量归一（0~1）。 */
        private double entryExposure;
        /** 近 N 提交变更次数归一（0~1）。 */
        private double churn;
        /** 密钥/权限/支付/反序列化等关键词命中归一（0~1）。 */
        private double keywordHits;
    }

    @Data
    @Builder
    public static class Weights {
        private double sastSeverity;
        private double entryExposure;
        private double churn;
        private double keywordHits;

        public static Weights defaults() {
            return Weights.builder()
                    .sastSeverity(0.4).entryExposure(0.3).churn(0.15).keywordHits(0.15).build();
        }
    }

    /** 深度档位阈值（score ≥ deep 才 DEEP；≥ sample 才 SAMPLE；否则预算外）。 */
    private final double deepThreshold;
    private final double sampleThreshold;
    private final Weights weights;

    public RiskScorePolicy() {
        this(0.6, 0.3, Weights.defaults());
    }

    public RiskScorePolicy(double deepThreshold, double sampleThreshold, Weights weights) {
        this.deepThreshold = deepThreshold;
        this.sampleThreshold = sampleThreshold;
        this.weights = weights == null ? Weights.defaults() : weights;
    }

    public double score(Factors factors) {
        if (factors == null) {
            return 0;
        }
        return clamp01(factors.getSastSeverity()) * weights.getSastSeverity()
                + clamp01(factors.getEntryExposure()) * weights.getEntryExposure()
                + clamp01(factors.getChurn()) * weights.getChurn()
                + clamp01(factors.getKeywordHits()) * weights.getKeywordHits();
    }

    /**
     * @param mandatory SAST finding 单元（恒 DEEP）
     * @param diffOnly  增量 diff 单元（DIFF_ONLY，除非 mandatory）
     */
    public AuditPlanUnit.DepthSuggestion decideDepth(double riskScore, boolean mandatory, boolean diffOnly) {
        if (mandatory) {
            return AuditPlanUnit.DepthSuggestion.DEEP;
        }
        if (diffOnly) {
            return AuditPlanUnit.DepthSuggestion.DIFF_ONLY;
        }
        if (riskScore >= deepThreshold) {
            return AuditPlanUnit.DepthSuggestion.DEEP;
        }
        if (riskScore >= sampleThreshold) {
            return AuditPlanUnit.DepthSuggestion.SAMPLE;
        }
        return AuditPlanUnit.DepthSuggestion.SAMPLE;
    }

    /** 深度理由（落库可解释）：因子分解 + 命中规则。 */
    public Map<String, Object> explain(Factors factors, double riskScore,
                                       AuditPlanUnit.DepthSuggestion depth) {
        Map<String, Object> explanation = new LinkedHashMap<String, Object>();
        explanation.put("riskScore", Double.valueOf(riskScore));
        explanation.put("factors.sastSeverity", Double.valueOf(clamp01(factors.getSastSeverity())));
        explanation.put("factors.entryExposure", Double.valueOf(clamp01(factors.getEntryExposure())));
        explanation.put("factors.churn", Double.valueOf(clamp01(factors.getChurn())));
        explanation.put("factors.keywordHits", Double.valueOf(clamp01(factors.getKeywordHits())));
        explanation.put("rule", riskScore >= deepThreshold ? "score>=deepThreshold"
                : riskScore >= sampleThreshold ? "score>=sampleThreshold" : "below-sample");
        explanation.put("depth", depth.name());
        return explanation;
    }

    private static double clamp01(double value) {
        if (Double.isNaN(value) || value < 0) {
            return 0;
        }
        return value > 1 ? 1 : value;
    }
}
