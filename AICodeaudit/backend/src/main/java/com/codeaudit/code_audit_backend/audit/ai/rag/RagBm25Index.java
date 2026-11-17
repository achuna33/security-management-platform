package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * BM25 倒排索引（A2）：索引加载后一次性构建，替换原「逐 chunk 重分词 + overlap 比率」
 * 的词法通道。
 *
 * <p>动机：①原 overlap/|queryTokens| 无 IDF——public/return/class 等全库公共词与稀有
 * 标识符同权，区分度被稀释；②原实现对全部 chunk 逐查询重分词（12k×800 字符/次）。
 * 本类构建时缓存倒排（token→(chunkId,tf)）与 IDF，查询侧只沿查询 token 的 postings
 * 累加，稀有词天然高权。实例按索引版本键缓存在检索器内，重建索引后自动失效。</p>
 */
final class RagBm25Index {

    static final double K1 = 1.2d;
    private static final double B = 0.75d;
    /** tf 打包位宽（chunkId<<20 | tf，tf<2^20）。 */
    private static final int TF_BITS = 20;
    private static final long TF_MASK = (1L << TF_BITS) - 1;

    private final double avgDocLen;
    private final int[] docLens;
    /** token → 打包的 (chunkId, tf) 序列。 */
    private final Map<String, long[]> postings;
    private final Map<String, Double> idf;

    private RagBm25Index(double avgDocLen, int[] docLens,
                         Map<String, long[]> postings, Map<String, Double> idf) {
        this.avgDocLen = avgDocLen;
        this.docLens = docLens;
        this.postings = postings;
        this.idf = idf;
    }

    static RagBm25Index build(List<LocalRagChunk> chunks) {
        Map<String, List<long[]>> tmpPostings = new HashMap<String, List<long[]>>();
        Map<String, Integer> df = new HashMap<String, Integer>();
        int[] docLens = new int[chunks.size()];
        long totalLen = 0;
        for (int i = 0; i < chunks.size(); i++) {
            LocalRagChunk chunk = chunks.get(i);
            if (chunk == null || chunk.getText() == null) {
                continue;
            }
            List<String> tokens = RagTextTokenizer.tokenize(chunk.getText());
            docLens[i] = tokens.size();
            totalLen += tokens.size();
            // 同一 token 在本文档内的 tf
            Map<String, Integer> tf = new HashMap<String, Integer>();
            for (String token : tokens) {
                Integer old = tf.get(token);
                tf.put(token, old == null ? Integer.valueOf(1) : Integer.valueOf(old + 1));
            }
            for (Map.Entry<String, Integer> e : tf.entrySet()) {
                List<long[]> posting = tmpPostings.get(e.getKey());
                if (posting == null) {
                    posting = new ArrayList<long[]>();
                    tmpPostings.put(e.getKey(), posting);
                }
                posting.add(new long[] {pack(i, e.getValue())});
                Integer dfOld = df.get(e.getKey());
                df.put(e.getKey(), dfOld == null ? Integer.valueOf(1) : Integer.valueOf(dfOld + 1));
            }
        }
        double avg = chunks.isEmpty() ? 0d : (double) totalLen / chunks.size();
        Map<String, long[]> postings = new HashMap<String, long[]>(tmpPostings.size());
        for (Map.Entry<String, List<long[]>> e : tmpPostings.entrySet()) {
            List<long[]> list = e.getValue();
            long[] packed = new long[list.size()];
            for (int i = 0; i < list.size(); i++) {
                packed[i] = list.get(i)[0];
            }
            postings.put(e.getKey(), packed);
        }
        Map<String, Double> idf = new HashMap<String, Double>(df.size());
        double n = chunks.size();
        for (Map.Entry<String, Integer> e : df.entrySet()) {
            int dfv = e.getValue();
            idf.put(e.getKey(), Double.valueOf(Math.log(1d + (n - dfv + 0.5d) / (dfv + 0.5d))));
        }
        return new RagBm25Index(Math.max(avg, 1d), docLens, postings, idf);
    }

    /**
     * 对查询 token 集做倒排累加，返回 chunkId → BM25 总分（仅含有词法命中的 chunk）。
     */
    Map<Integer, Double> scoreAll(Set<String> queryTokens) {
        Map<Integer, Double> scores = new HashMap<Integer, Double>();
        for (String token : queryTokens) {
            long[] posting = postings.get(token);
            if (posting == null) {
                continue;
            }
            Double idfVal = idf.get(token);
            if (idfVal == null) {
                continue;
            }
            double idf = idfVal.doubleValue();
            for (int i = 0; i < posting.length; i++) {
                int chunkId = (int) (posting[i] >>> TF_BITS);
                int tf = (int) (posting[i] & TF_MASK);
                double lenNorm = K1 * (1d - B + B * docLens[chunkId] / avgDocLen);
                double term = idf * tf * (K1 + 1d) / (tf + lenNorm);
                Double old = scores.get(chunkId);
                scores.put(chunkId, Double.valueOf((old == null ? 0d : old.doubleValue()) + term));
            }
        }
        return scores;
    }

    /** BM25 总分归一到 (0,1)，保持与权重混分（0.3/0.7）的尺度兼容。 */
    static double normalize(double bm25Total) {
        return bm25Total / (bm25Total + K1);
    }

    private static long pack(int chunkId, int tf) {
        return ((long) chunkId << TF_BITS) | tf;
    }
}
