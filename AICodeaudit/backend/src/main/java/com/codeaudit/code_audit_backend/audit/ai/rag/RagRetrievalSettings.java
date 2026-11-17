package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;

/**
 * 检索权重/阈值设置。
 *
 * <p>两个来源：①简化直配 {@code fromDirect(keywordWeight, embedWeight, topK, minScore)}
 * （由 {@code rag.retrieval.*} properties 驱动，B8 新增——配置面与属性文件同源）；
 * ②历史遗留 {@link #fromProcessRuleJson}（Dify Dataset 时代的 processRule.retrieval_model
 * 形态，Dify 已拆除，仅为存量 RagKbCreateConfig 行数据保留解析兼容一版，不再新增写入方）。
 * 直配未设置（负值）时回落历史配置，再回落 {@link #defaults()}。</p>
 */
public final class RagRetrievalSettings {

    public static final String METHOD_HYBRID = "hybrid_search";
    public static final String METHOD_SEMANTIC = "semantic_search";
    public static final String METHOD_KEYWORD = "full_text_search";

    public final String searchMethod;
    public final double keywordWeight;
    public final double embedWeight;
    public final int topK;
    public final double minScore;

    public RagRetrievalSettings(String searchMethod, double keywordWeight, double embedWeight,
                                int topK, double minScore) {
        this.searchMethod = searchMethod == null ? METHOD_HYBRID : searchMethod;
        double kw = clamp01(keywordWeight);
        double em = clamp01(embedWeight);
        if (kw + em <= 0d) {
            kw = 0.3d;
            em = 0.7d;
        }
        double sum = kw + em;
        this.keywordWeight = kw / sum;
        this.embedWeight = em / sum;
        this.topK = topK <= 0 ? 5 : topK;
        this.minScore = minScore;
    }

    public static RagRetrievalSettings defaults() {
        return new RagRetrievalSettings(METHOD_HYBRID, 0.3d, 0.7d, 5, 0.05d);
    }

    /**
     * B8 简化直配：{@code rag.retrieval.keyword-weight/embed-weight/top-k/min-score}。
     * 包装类型 null=未设置该维度（维度间独立回退默认）；全部未设置返回 null
     * （调用方回落历史配置/defaults）。minScore 语义：候选门槛混合分（0..1），非 RRF 名次分。
     */
    public static RagRetrievalSettings fromDirect(Double keywordWeight, Double embedWeight,
                                                  Integer topK, Double minScore) {
        if (keywordWeight == null && embedWeight == null && topK == null && minScore == null) {
            return null;
        }
        return new RagRetrievalSettings(METHOD_HYBRID,
                keywordWeight == null ? 0.3d : keywordWeight.doubleValue(),
                embedWeight == null ? 0.7d : embedWeight.doubleValue(),
                topK == null || topK.intValue() <= 0 ? 5 : topK.intValue(),
                minScore == null ? 0.05d : minScore.doubleValue());
    }

    /**
     * @deprecated Dify Dataset 配置形态（Dify 已拆除）——仅为存量 RagKbCreateConfig 行
     * 保留解析兼容一版；新配置请走 {@code rag.retrieval.*} 直配（{@link #fromDirect}）。
     */
    @Deprecated
    public static RagRetrievalSettings fromProcessRuleJson(String json) {
        if (json == null || json.trim().isEmpty()) {
            return defaults();
        }
        try {
            JSONObject root = JSON.parseObject(json);
            if (root == null) {
                return defaults();
            }
            JSONObject retrieval = root.getJSONObject("retrieval_model");
            if (retrieval == null) {
                return defaults();
            }
            String method = retrieval.getString("search_method");
            int topK = retrieval.containsKey("top_k") ? retrieval.getIntValue("top_k") : 5;
            double minScore = 0.05d;
            if (retrieval.getBooleanValue("score_threshold_enabled") && retrieval.containsKey("score_threshold")) {
                minScore = retrieval.getDoubleValue("score_threshold");
            }
            if (METHOD_SEMANTIC.equals(method)) {
                return new RagRetrievalSettings(method, 0d, 1d, topK, minScore);
            }
            if (METHOD_KEYWORD.equals(method)) {
                return new RagRetrievalSettings(method, 1d, 0d, topK, minScore);
            }
            double embed = 0.7d;
            double keyword = 0.3d;
            JSONObject weights = retrieval.getJSONObject("weights");
            if (weights != null) {
                JSONObject vector = weights.getJSONObject("vector_setting");
                JSONObject kw = weights.getJSONObject("keyword_setting");
                if (vector != null && vector.containsKey("vector_weight")) {
                    embed = vector.getDoubleValue("vector_weight");
                }
                if (kw != null && kw.containsKey("keyword_weight")) {
                    keyword = kw.getDoubleValue("keyword_weight");
                } else {
                    keyword = 1d - embed;
                }
            }
            return new RagRetrievalSettings(METHOD_HYBRID, keyword, embed, topK, minScore);
        } catch (Exception e) {
            return defaults();
        }
    }

    private static double clamp01(double v) {
        if (v < 0d) {
            return 0d;
        }
        if (v > 1d) {
            return 1d;
        }
        return v;
    }
}
