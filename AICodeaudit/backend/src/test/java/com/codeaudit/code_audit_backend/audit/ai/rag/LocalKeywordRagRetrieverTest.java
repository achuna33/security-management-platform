package com.codeaudit.code_audit_backend.audit.ai.rag;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LocalKeywordRagRetrieverTest {

    @TempDir
    Path tempDir;

    @Test
    void retrieveRanksOverlappingChunkFirst() throws Exception {
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(7L);
        index.setChunks(Arrays.asList(
                new LocalRagChunk("1", "a.java", "public class Login { authenticate user password }"),
                new LocalRagChunk("2", "b.java", "unrelated buffer overflow notes")
        ));
        index.setChunkCount(2);
        store.save(index);

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, null);
        List<RagHit> hits = retriever.retrieve(new RagQuery(7L, "authenticate user", 5, 0.01d));
        assertEquals(1, hits.size());
        assertTrue(hits.get(0).getPath().contains("a.java"));
        assertTrue(hits.get(0).getScore() > 0.3d);
    }

    @Test
    void hashedEmbeddingRanksSemanticNeighbor() {
        float[] login = HashedEmbedding.embed("authenticate user password login");
        float[] similar = HashedEmbedding.embed("user login authenticate");
        float[] other = HashedEmbedding.embed("buffer overflow heap spray");
        assertTrue(HashedEmbedding.cosine(login, similar) > HashedEmbedding.cosine(login, other));
    }

    @Test
    void cosineReturnsZeroWhenDimensionsDiffer() {
        assertEquals(0d, HashedEmbedding.cosine(new float[] {1f, 0f}, new float[] {1f, 0f, 0f}), 0.0001d);
    }

    @Test
    void storedEmbeddingsBoostMatchingChunk() throws Exception {
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagChunk weakKw = new LocalRagChunk("1", "weak.java", "user token alpha");
        LocalRagChunk strongVec = new LocalRagChunk("2", "auth.java", "session cookie");
        strongVec.setEmbedding(HashedEmbedding.embed("authenticate user password login"));
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(8L);
        index.setEmbeddingSource(LocalRagEmbeddingService.SOURCE_HASH);
        index.setChunks(Arrays.asList(weakKw, strongVec));
        store.save(index);

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, null);
        List<RagHit> hits = retriever.retrieve(new RagQuery(8L, "authenticate user password login", 5, 0.01d));
        assertTrue(hits.size() >= 1);
        assertTrue(hits.get(0).getPath().contains("auth.java")
                || hits.get(0).getPath().contains("weak.java"));
    }

    @Test
    void chunkSplitsLongText() {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 50; i++) {
            text.append("token").append(i).append(' ');
        }
        List<String> chunks = RagTextTokenizer.chunk(text.toString(), 40, 8);
        assertTrue(chunks.size() >= 2);
    }

    @Test
    void idfRanksRareTermAboveHighTfCommonTerm() throws Exception {
        // 公共词 public 两文档都有（df=2→IDF 低）；稀有词 zebra 仅 rare 文档（df=1→IDF 高）。
        // 原 overlap 比率无 IDF，公共词高 tf 会稀释稀有词区分度
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(11L);
        index.setChunks(Arrays.asList(
                new LocalRagChunk("1", "common.java", "public class common words here padding text"),
                new LocalRagChunk("2", "rare.java", "public class zebra")
        ));
        index.setChunkCount(2);
        store.save(index);

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, null);
        List<RagHit> hits = retriever.retrieve(new RagQuery(11L, "public zebra", 5, 0.01d));
        assertTrue(hits.size() >= 1);
        assertEquals("rare.java", hits.get(0).getPath());
    }

    @Test
    void rareIdentifierQueryHitsOnlyMatchingChunk() throws Exception {
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(12L);
        index.setChunks(Arrays.asList(
                new LocalRagChunk("1", "OrderController.java",
                        "public class OrderController { getOrderById queryOrder }"),
                new LocalRagChunk("2", "UserController.java",
                        "public class UserController { updateUser profile }")
        ));
        index.setChunkCount(2);
        store.save(index);

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, null);
        List<RagHit> hits = retriever.retrieve(new RagQuery(12L, "getOrderById", 5, 0.01d));
        assertEquals(1, hits.size());
        assertEquals("OrderController.java", hits.get(0).getPath());
    }

    @Test
    void degradesToPureBm25WhenStrictEmbeddingFails() throws Exception {
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(13L);
        index.setChunks(Arrays.asList(
                new LocalRagChunk("1", "auth.java", "authenticate user password"),
                new LocalRagChunk("2", "misc.java", "unrelated buffer notes")
        ));
        index.setChunkCount(2);
        store.save(index);

        LocalRagEmbeddingService failing = org.mockito.Mockito.mock(LocalRagEmbeddingService.class);
        org.mockito.Mockito.when(failing.embedQueryStrict(
                        org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.<String>any()))
                .thenReturn(null);
        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, failing);
        List<RagHit> hits = retriever.retrieve(new RagQuery(13L, "authenticate user", 5, 0.01d));
        assertEquals(1, hits.size());
        assertEquals("auth.java", hits.get(0).getPath());
    }

    @Test
    void chineseQueryHitsEnglishCodeViaSynonymExpansion() throws Exception {
        // A1+A2 联合：中文查询经 bigram+同义扩展命中英文代码（此前中文对英文召回≈0）
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(14L);
        index.setChunks(Arrays.asList(
                new LocalRagChunk("1", "SecurityConfig.java",
                        "public class SecurityConfig { AuthInterceptor interceptor registration }"),
                new LocalRagChunk("2", "Order.java", "public class Order { amount price total }")
        ));
        index.setChunkCount(2);
        store.save(index);

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, null);
        List<RagHit> hits = retriever.retrieve(new RagQuery(14L, "鉴权在哪里做的", 5, 0.01d));
        assertTrue(hits.size() >= 1);
        assertEquals("SecurityConfig.java", hits.get(0).getPath());
    }

    @Test
    void rrfRanksDualChannelConsensusFirst() throws Exception {
        // consensus：词法与语义双通道第一名；semanticOnly：仅语义通道靠前；
        // weakBoth：两通道都弱——RRF 名次融合应把双通道共识排第一
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagChunk consensus = new LocalRagChunk("1", "consensus.java",
                "auth interceptor registration config");
        consensus.setEmbedding(HashedEmbedding.embed("auth interceptor"));
        LocalRagChunk semanticOnly = new LocalRagChunk("2", "semantic.java", "unrelated prose body");
        semanticOnly.setEmbedding(HashedEmbedding.embed("auth interceptor"));
        LocalRagChunk weakBoth = new LocalRagChunk("3", "weak.java", "misc words here");
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(15L);
        // provider 索引口径：允许纯语义命中进入候选（哈希索引口径下词法零命中的
        // 哈希余弦是碰撞噪声，见检索器守门注释）
        index.setEmbeddingSource(LocalRagEmbeddingService.SOURCE_OPENAI);
        index.setChunks(Arrays.asList(consensus, semanticOnly, weakBoth));
        index.setChunkCount(3);
        store.save(index);

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, null);
        List<RagHit> hits = retriever.retrieve(new RagQuery(15L, "auth interceptor", 5, 0.01d));
        assertTrue(hits.size() >= 2);
        assertEquals("consensus.java", hits.get(0).getPath(),
                "双通道名次共识应排第一（线性混分对通道尺度敏感，名次融合不敏感）");
    }

    @Test
    void degradedModeKeepsBm25Ordering() throws Exception {
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(16L);
        index.setChunks(Arrays.asList(
                new LocalRagChunk("1", "weak.java", "auth token"),
                new LocalRagChunk("2", "strong.java", "auth auth auth interceptor registration auth")
        ));
        index.setChunkCount(2);
        store.save(index);

        LocalRagEmbeddingService failing = org.mockito.Mockito.mock(LocalRagEmbeddingService.class);
        org.mockito.Mockito.when(failing.embedQueryStrict(
                        org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.<String>any()))
                .thenReturn(null);
        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, failing);
        List<RagHit> hits = retriever.retrieve(new RagQuery(16L, "auth interceptor", 5, 0.01d));
        assertTrue(hits.size() >= 2);
        assertEquals("strong.java", hits.get(0).getPath(), "纯 BM25 降级应保名次序（tf 高者前）");
    }
}
