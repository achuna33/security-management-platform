package com.codeaudit.code_audit_backend.audit.ai.rag;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RagRetrievalSettingsTest {

    @Test
    void parsesHybridWeightsFromProcessRule() {
        String json = "{\"retrieval_model\":{\"search_method\":\"hybrid_search\",\"top_k\":8,"
                + "\"score_threshold_enabled\":true,\"score_threshold\":0.2,"
                + "\"weights\":{\"vector_setting\":{\"vector_weight\":0.7},"
                + "\"keyword_setting\":{\"keyword_weight\":0.3}}}}";
        RagRetrievalSettings s = RagRetrievalSettings.fromProcessRuleJson(json);
        assertEquals(RagRetrievalSettings.METHOD_HYBRID, s.searchMethod);
        assertEquals(0.3d, s.keywordWeight, 0.0001d);
        assertEquals(0.7d, s.embedWeight, 0.0001d);
        assertEquals(8, s.topK);
        assertEquals(0.2d, s.minScore, 0.0001d);
    }

    @Test
    void semanticSearchUsesEmbeddingOnly() {
        String json = "{\"retrieval_model\":{\"search_method\":\"semantic_search\",\"top_k\":3}}";
        RagRetrievalSettings s = RagRetrievalSettings.fromProcessRuleJson(json);
        assertEquals(0d, s.keywordWeight, 0.0001d);
        assertEquals(1d, s.embedWeight, 0.0001d);
    }

    @Test
    void fullTextSearchUsesKeywordOnly() {
        String json = "{\"retrieval_model\":{\"search_method\":\"full_text_search\"}}";
        RagRetrievalSettings s = RagRetrievalSettings.fromProcessRuleJson(json);
        assertEquals(1d, s.keywordWeight, 0.0001d);
        assertEquals(0d, s.embedWeight, 0.0001d);
    }

    @Test
    void directConfigOverridesWithPerDimensionFallback() {
        // 全量直配
        RagRetrievalSettings full = RagRetrievalSettings.fromDirect(0.5d, 0.5d, 8, 0.1d);
        assertEquals(0.5d, full.keywordWeight, 0.0001d);
        assertEquals(8, full.topK);
        assertEquals(0.1d, full.minScore, 0.0001d);
        // 部分直配：未设置维度回默认
        RagRetrievalSettings partial = RagRetrievalSettings.fromDirect(null, null, 9, null);
        assertEquals(0.3d, partial.keywordWeight, 0.0001d);
        assertEquals(9, partial.topK);
        // 全部未设置 → null（调用方回落历史配置/默认）
        org.junit.jupiter.api.Assertions.assertNull(
                RagRetrievalSettings.fromDirect(null, null, null, null));
    }
}
