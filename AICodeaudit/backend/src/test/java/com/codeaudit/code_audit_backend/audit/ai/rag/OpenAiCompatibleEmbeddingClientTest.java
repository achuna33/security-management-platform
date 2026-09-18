package com.codeaudit.code_audit_backend.audit.ai.rag;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class OpenAiCompatibleEmbeddingClientTest {

    @Test
    void embeddingsUrlAppendsPath() {
        assertEquals("https://api.example.com/v1/embeddings",
                OpenAiCompatibleEmbeddingClient.embeddingsUrl("https://api.example.com/v1"));
        assertEquals("https://api.example.com/v1/embeddings",
                OpenAiCompatibleEmbeddingClient.embeddingsUrl("https://api.example.com/v1/chat/completions"));
        assertEquals("https://api.example.com/v1/embeddings",
                OpenAiCompatibleEmbeddingClient.embeddingsUrl("https://api.example.com/v1/embeddings/"));
    }

    @Test
    void parseEmbeddingsOrdersByIndex() {
        String raw = "{\"data\":["
                + "{\"index\":1,\"embedding\":[0.0,1.0]},"
                + "{\"index\":0,\"embedding\":[1.0,0.0]}"
                + "]}";
        List<float[]> vecs = OpenAiCompatibleEmbeddingClient.parseEmbeddings(raw, 2);
        assertNotNull(vecs);
        assertEquals(2, vecs.size());
        assertEquals(1.0f, vecs.get(0)[0], 0.0001f);
        assertEquals(1.0f, vecs.get(1)[1], 0.0001f);
    }
}
