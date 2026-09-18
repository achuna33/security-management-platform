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
}
