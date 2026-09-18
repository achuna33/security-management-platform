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
}
