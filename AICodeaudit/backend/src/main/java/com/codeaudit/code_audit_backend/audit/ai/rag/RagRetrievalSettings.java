package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;

/**
 * 从前端 create-config.processRule.retrieval_model 解析检索权重。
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
