package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.codeaudit.code_audit_backend.entity.RagKbCreateConfig;
import com.codeaudit.code_audit_backend.repository.RagKbCreateConfigRepository;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class LocalKeywordRagRetriever implements RagRetriever {

    private final LocalRagIndexStore indexStore;
    private final LocalRagEmbeddingService embeddingService;
    private final RagKbCreateConfigRepository createConfigRepository;

    /**
     * BM25 倒排缓存（A2/A3）：键=projectId|updatedAt|chunkCount（索引版本指纹），
     * 重建索引后键变即失效，无需显式失效联动。容量 8 项目（万级 chunk 构建约百毫秒级）。
     */
    private final Cache<String, RagBm25Index> bm25Cache = Caffeine.newBuilder().maximumSize(8).build();

    /**
     * B4：RRF（reciprocal rank fusion）排序——对 BM25 名次与余弦名次做
     * {@code 1/(K+rank)} 加权和，替换原线性混分。名次融合无分数尺度对齐问题
     * （原实现需 cosine>0.15 硬门补尺度错配的窟窿）；向量通道缺席时自然退化为
     * BM25 名次序，无需专门降级分支。RRF_K=60 为标准常数。
     */
    private static final double RRF_K = 60d;

    public LocalKeywordRagRetriever(LocalRagIndexStore indexStore, LocalRagEmbeddingService embeddingService) {
        this(indexStore, embeddingService, null);
    }

    /** B8 简化直配（rag.retrieval.*）；@Value 未注入（手工构造/未配置）时为 null=未设置。 */
    @org.springframework.beans.factory.annotation.Value("${rag.retrieval.keyword-weight:#{null}}")
    private Double directKeywordWeight;
    @org.springframework.beans.factory.annotation.Value("${rag.retrieval.embed-weight:#{null}}")
    private Double directEmbedWeight;
    @org.springframework.beans.factory.annotation.Value("${rag.retrieval.top-k:#{null}}")
    private Integer directTopK;
    @org.springframework.beans.factory.annotation.Value("${rag.retrieval.min-score:#{null}}")
    private Double directMinScore;

    @Autowired
    public LocalKeywordRagRetriever(LocalRagIndexStore indexStore,
                                    LocalRagEmbeddingService embeddingService,
                                    RagKbCreateConfigRepository createConfigRepository) {
        this.indexStore = indexStore;
        this.embeddingService = embeddingService;
        this.createConfigRepository = createConfigRepository;
    }

    @Override
    public List<RagHit> retrieve(RagQuery query) {
        if (query == null || query.getProjectId() == null || query.getQuery().trim().isEmpty()) {
            return Collections.emptyList();
        }
        LocalRagIndex index = indexStore.load(query.getProjectId());
        if (index == null || index.getChunks() == null || index.getChunks().isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> queryTokens = RagTextTokenizer.uniqueTokens(query.getQuery());
        if (queryTokens.isEmpty()) {
            return Collections.emptyList();
        }
        // A1：查询侧中英同义扩展（鉴权→auth 等），索引侧不扩
        queryTokens.addAll(SecurityTermSynonyms.expand(query.getQuery(), queryTokens));
        // 严格查询向量：上游 embedding 失败返回 null（而非哈希回退——哈希向量与
        // 语义索引向量空间不匹配，余弦噪声会污染评分），此时降级纯 BM25 名次序
        float[] queryVec = embeddingService != null
                ? embeddingService.embedQueryStrict(query.getQuery(), index.getEmbeddingSource(), index.getEmbeddingModel())
                : HashedEmbedding.embed(query.getQuery());
        boolean vectorUsable = queryVec != null;
        RagBm25Index bm25 = bm25IndexFor(index, query.getProjectId());
        Map<Integer, Double> bm25Scores = bm25.scoreAll(queryTokens);
        RagRetrievalSettings weights = resolveSettings(query.getProjectId());
        double minScore = query.getMinScore() > 0d ? query.getMinScore() : weights.minScore;
        List<LocalRagChunk> chunks = index.getChunks();
        // 纯语义命中（词法零命中）只对真实 provider 向量开放：哈希向量本质是词法信号，
        // 词法零命中的哈希余弦是 64 维桶碰撞噪声（B4 实测曾把无关文档抬进 RRF 名次通道）
        boolean providerIndex = com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagEmbeddingService.SOURCE_OPENAI
                .equals(index.getEmbeddingSource());

        // ① 候选收集 + 门槛（通道分数 0..1，沿用既有 minScore 语义）
        List<Candidate> candidates = new ArrayList<Candidate>();
        if (vectorUsable) {
            for (int i = 0; i < chunks.size(); i++) {
                LocalRagChunk chunk = chunks.get(i);
                if (chunk == null || chunk.getText() == null) {
                    continue;
                }
                Double bm = bm25Scores.get(Integer.valueOf(i));
                double keyword = bm == null ? 0d : RagBm25Index.normalize(bm.doubleValue());
                float[] docVec = chunk.getEmbedding();
                boolean realVector = docVec != null && docVec.length > 0;
                if (!realVector) {
                    docVec = HashedEmbedding.embed(chunk.getText());
                }
                double cosine = HashedEmbedding.cosine(queryVec, docVec);
                // 词法命中（BM25>0）或语义近邻（cosine>0.15）才计入；
                // 词法零命中且非真实向量的余弦（哈希碰撞）不构成语义近邻
                if (keyword <= 0d && (cosine <= 0.15d || !providerIndex || !realVector)) {
                    continue;
                }
                double blend = weights.keywordWeight * keyword
                        + weights.embedWeight * Math.max(0d, cosine);
                if (blend >= minScore) {
                    candidates.add(new Candidate(i, chunk, keyword, Math.max(0d, cosine), blend));
                }
            }
        } else {
            for (Map.Entry<Integer, Double> e : bm25Scores.entrySet()) {
                int i = e.getKey().intValue();
                if (i < 0 || i >= chunks.size()) {
                    continue;
                }
                LocalRagChunk chunk = chunks.get(i);
                if (chunk == null || chunk.getText() == null) {
                    continue;
                }
                double keyword = RagBm25Index.normalize(e.getValue().doubleValue());
                double blend = weights.keywordWeight * keyword;
                if (blend >= minScore) {
                    candidates.add(new Candidate(i, chunk, keyword, 0d, blend));
                }
            }
        }
        // ② RRF 名次融合排序（B4）：通道内名次 → 1/(K+rank)，通道权重沿用配置语义
        final Map<Integer, Integer> bm25Rank = rankBy(candidates, true);
        final Map<Integer, Integer> cosineRank = vectorUsable ? rankBy(candidates, false) : null;
        Collections.sort(candidates, new Comparator<Candidate>() {
            @Override
            public int compare(Candidate a, Candidate b) {
                return Double.compare(rrfScore(b), rrfScore(a));
            }

            private double rrfScore(Candidate c) {
                double score = 0d;
                Integer rank = bm25Rank.get(Integer.valueOf(c.index));
                if (rank != null) {
                    score += weights.keywordWeight / (RRF_K + rank.intValue());
                }
                if (cosineRank != null) {
                    rank = cosineRank.get(Integer.valueOf(c.index));
                    if (rank != null) {
                        score += weights.embedWeight / (RRF_K + rank.intValue());
                    }
                }
                return score;
            }
        });
        int topK = query.getTopK();
        List<RagHit> hits = new ArrayList<RagHit>(Math.min(topK, candidates.size()));
        for (Candidate candidate : candidates) {
            if (hits.size() >= topK) {
                break;
            }
            LocalRagChunk chunk = candidate.chunk;
            // score=门槛分（0..1 混合分，沿用既有 minScore/展示语义）；排序由 RRF 名次决定
            hits.add(new RagHit(chunk.getPath(), chunk.getText(), candidate.blend,
                    chunk.getStartLine(), chunk.getEndLine(), chunk.getSymbols(), chunk.getKind()));
        }
        return hits;
    }

    /** 候选通道内名次（1 起）：keyword 通道按 BM25 分，cosine 通道按余弦分。 */
    private static Map<Integer, Integer> rankBy(List<Candidate> candidates, boolean byKeyword) {
        List<Candidate> sorted = new ArrayList<Candidate>(candidates);
        Collections.sort(sorted, new Comparator<Candidate>() {
            @Override
            public int compare(Candidate a, Candidate b) {
                double av = byKeyword ? a.keyword : a.cosine;
                double bv = byKeyword ? b.keyword : b.cosine;
                return Double.compare(bv, av);
            }
        });
        Map<Integer, Integer> ranks = new HashMap<Integer, Integer>(sorted.size());
        int rank = 0;
        for (Candidate candidate : sorted) {
            // 同分同名次（罕见）：前者占先即可
            ranks.put(Integer.valueOf(candidate.index), Integer.valueOf(++rank));
        }
        return ranks;
    }

    /** 按索引版本指纹取/建 BM25 倒排（同版本复用，重建自动失效）。 */
    private RagBm25Index bm25IndexFor(LocalRagIndex index, Long projectId) {
        String versionKey = projectId + "|" + index.getUpdatedAt() + "|" + index.getChunkCount();
        RagBm25Index cached = bm25Cache.getIfPresent(versionKey);
        if (cached != null) {
            return cached;
        }
        RagBm25Index built = RagBm25Index.build(index.getChunks());
        bm25Cache.put(versionKey, built);
        return built;
    }

    private RagRetrievalSettings resolveSettings(Long projectId) {
        // B8：直配优先（rag.retrieval.*），未配置回落历史 processRuleJson，再回落默认
        RagRetrievalSettings direct = RagRetrievalSettings.fromDirect(
                directKeywordWeight, directEmbedWeight, directTopK, directMinScore);
        if (direct != null) {
            return direct;
        }
        if (createConfigRepository == null || projectId == null) {
            return RagRetrievalSettings.defaults();
        }
        try {
            RagKbCreateConfig cfg = createConfigRepository.findByProjectId(projectId).orElse(null);
            if (cfg == null) {
                return RagRetrievalSettings.defaults();
            }
            return RagRetrievalSettings.fromProcessRuleJson(cfg.getProcessRuleJson());
        } catch (Exception e) {
            return RagRetrievalSettings.defaults();
        }
    }

    /** 单候选：chunk 下标 + 两通道分数 + 门槛混合分（0..1，沿用既有展示/阈值语义）。 */
    private static final class Candidate {
        final int index;
        final LocalRagChunk chunk;
        final double keyword;
        final double cosine;
        final double blend;

        Candidate(int index, LocalRagChunk chunk, double keyword, double cosine, double blend) {
            this.index = index;
            this.chunk = chunk;
            this.keyword = keyword;
            this.cosine = cosine;
            this.blend = blend;
        }
    }
}
