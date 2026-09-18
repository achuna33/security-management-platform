package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.List;

/**
 * 同源哈希向量：与分词同一套 token，不依赖外部 embedding API。
 */
public final class HashedEmbedding {

    public static final int DIM = 64;

    private HashedEmbedding() {
    }

    public static float[] embed(String text) {
        return embedTokens(RagTextTokenizer.tokenize(text));
    }

    public static float[] embedTokens(List<String> tokens) {
        float[] vec = new float[DIM];
        if (tokens == null || tokens.isEmpty()) {
            return vec;
        }
        for (int i = 0; i < tokens.size(); i++) {
            int h = tokens.get(i).hashCode();
            int idx = (h & 0x7fffffff) % DIM;
            vec[idx] += 1f;
        }
        float norm = 0f;
        for (int i = 0; i < DIM; i++) {
            norm += vec[i] * vec[i];
        }
        norm = (float) Math.sqrt(norm);
        if (norm > 0f) {
            for (int i = 0; i < DIM; i++) {
                vec[i] /= norm;
            }
        }
        return vec;
    }

    public static double cosine(float[] a, float[] b) {
        if (a == null || b == null || a.length == 0 || b.length == 0 || a.length != b.length) {
            return 0d;
        }
        int n = a.length;
        double dot = 0d;
        double na = 0d;
        double nb = 0d;
        for (int i = 0; i < n; i++) {
            dot += a[i] * b[i];
            na += a[i] * a[i];
            nb += b[i] * b[i];
        }
        if (na == 0d || nb == 0d) {
            return 0d;
        }
        return dot / (Math.sqrt(na) * Math.sqrt(nb));
    }
}
