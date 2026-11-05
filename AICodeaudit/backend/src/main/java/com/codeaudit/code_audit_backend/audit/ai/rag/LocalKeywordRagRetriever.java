package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.codeaudit.code_audit_backend.entity.RagKbCreateConfig;
import com.codeaudit.code_audit_backend.repository.RagKbCreateConfigRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

@Service
public class LocalKeywordRagRetriever implements RagRetriever {

    private final LocalRagIndexStore indexStore;
    private final LocalRagEmbeddingService embeddingService;
    private final RagKbCreateConfigRepository createConfigRepository;

    public LocalKeywordRagRetriever(LocalRagIndexStore indexStore, LocalRagEmbeddingService embeddingService) {
        this(indexStore, embeddingService, null);
    }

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
        String source = index.getEmbeddingSource();
        // 严格查询向量：上游 embedding 失败返回 null（而非哈希回退——哈希向量与
        // 语义索引向量空间不匹配，余弦噪声会污染混合评分），此时降级纯关键词检索
        float[] queryVec = embeddingService != null
                ? embeddingService.embedQueryStrict(query.getQuery(), source, index.getEmbeddingModel())
                : HashedEmbedding.embed(query.getQuery());
        boolean vectorUsable = queryVec != null;
        List<RagHit> hits = new ArrayList<RagHit>();
        for (LocalRagChunk chunk : index.getChunks()) {
            if (chunk == null || chunk.getText() == null) {
                continue;
            }
            Set<String> docTokens = RagTextTokenizer.uniqueTokens(chunk.getText());
            int overlap = 0;
            for (String token : queryTokens) {
                if (docTokens.contains(token)) {
                    overlap++;
                }
            }
            double keyword = overlap / (double) queryTokens.size();
            double cosine = 0d;
            if (vectorUsable) {
                float[] docVec = chunk.getEmbedding();
                if (docVec == null || docVec.length == 0) {
                    docVec = HashedEmbedding.embed(chunk.getText());
                }
                cosine = HashedEmbedding.cosine(queryVec, docVec);
            }
            RagRetrievalSettings weights = resolveSettings(query.getProjectId());
            double score = weights.keywordWeight * keyword + weights.embedWeight * Math.max(0d, cosine);
            double minScore = query.getMinScore() > 0d ? query.getMinScore() : weights.minScore;
            // 纯关键词降级：不再要求 cosine>0.15（向量不可用时该条件必然挡掉全部命中）
            boolean hit = vectorUsable
                    ? (score >= minScore && (overlap > 0 || cosine > 0.15d))
                    : (score >= minScore && overlap > 0);
            if (hit) {
                hits.add(new RagHit(chunk.getPath(), chunk.getText(), score));
            }
        }
        Collections.sort(hits, new Comparator<RagHit>() {
            @Override
            public int compare(RagHit a, RagHit b) {
                return Double.compare(b.getScore(), a.getScore());
            }
        });
        if (hits.size() > query.getTopK()) {
            return new ArrayList<RagHit>(hits.subList(0, query.getTopK()));
        }
        return hits;
    }

    private RagRetrievalSettings resolveSettings(Long projectId) {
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
}
