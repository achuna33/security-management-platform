package com.codeaudit.code_audit_backend.audit.ai.rag;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LocalRagIndexStoreTest {

    @TempDir
    Path tempDir;

    private LocalRagIndexStore newStore() {
        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        return store;
    }

    private LocalRagIndex sampleIndex(Long projectId, String text) {
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(projectId);
        index.setChunkCount(1);
        index.setChunks(Arrays.asList(new LocalRagChunk("1", "a.java", text)));
        return index;
    }

    @Test
    void loadAfterSaveReturnsCachedInstance() throws Exception {
        LocalRagIndexStore store = newStore();
        LocalRagIndex saved = sampleIndex(21L, "alpha");
        store.save(saved);
        assertTrue(store.exists(21L));
        // 二次 load 命中缓存：同一实例（不再重读重解析 index.json）
        assertSame(saved, store.load(21L));
        assertSame(saved, store.load(21L));
    }

    @Test
    void saveOverwritesCacheWithNewIndex() throws Exception {
        LocalRagIndexStore store = newStore();
        store.save(sampleIndex(22L, "old content"));
        LocalRagIndex updated = sampleIndex(22L, "new content");
        store.save(updated);
        LocalRagIndex loaded = store.load(22L);
        assertNotNull(loaded);
        assertSame(updated, loaded);
        assertEquals("new content", loaded.getChunks().get(0).getText());
    }

    @Test
    void deleteInvalidatesCache() throws Exception {
        LocalRagIndexStore store = newStore();
        store.save(sampleIndex(23L, "alpha"));
        assertNotNull(store.load(23L));
        assertTrue(store.delete(23L));
        assertNull(store.load(23L));
        assertFalse(store.exists(23L));
    }

    @Test
    void loadMissingProjectReturnsNull() {
        LocalRagIndexStore store = newStore();
        assertNull(store.load(999L));
    }

    @Test
    void vectorSidecarRoundTrip() throws Exception {
        LocalRagIndexStore store = newStore();
        LocalRagChunk withVec = new LocalRagChunk("1", "a.java", "authenticate user password");
        float[] vector = new float[] {0.1f, 0.2f, 0.3f, 0.4f};
        withVec.setEmbedding(vector);
        LocalRagChunk noVec = new LocalRagChunk("2", "b.java", "unrelated notes");
        noVec.setEmbedding(null);
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(31L);
        index.setIndexVersion(Integer.valueOf(2));
        index.setChunkCount(2);
        index.setChunks(Arrays.asList(withVec, noVec));
        store.save(index);

        // json 不再内嵌向量（体积治理），sidecar 二进制回填
        String json = new String(java.nio.file.Files.readAllBytes(
                store.indexPath(31L)), java.nio.charset.StandardCharsets.UTF_8);
        assertFalse(json.contains("embedding"), "index.json 不应再包含 embedding 数组");
        assertTrue(java.nio.file.Files.isRegularFile(store.vectorPath(31L)), "index.vec 应存在");

        // 缓存失效后重新 load：向量经 sidecar 回填且值一致——用新 store 实例绕过缓存验证
        LocalRagIndexStore fresh = newStore();
        LocalRagIndex loaded = fresh.load(31L);
        assertNotNull(loaded);
        assertNotNull(loaded.getChunks().get(0).getEmbedding());
        float[] restored = loaded.getChunks().get(0).getEmbedding();
        assertEquals(4, restored.length);
        assertEquals(0.1f, restored[0], 0.0001f);
        assertEquals(0.4f, restored[3], 0.0001f);
        assertNull(loaded.getChunks().get(1).getEmbedding(), "无向量块保持 null");
    }

    @Test
    void legacyV1IndexWithoutSidecarStillLoads() throws Exception {
        LocalRagIndexStore store = newStore();
        // 手写 v1 形态：向量内嵌 JSON、无 indexVersion、无 sidecar
        LocalRagChunk chunk = new LocalRagChunk("1", "a.java", "authenticate user");
        LocalRagIndex index = new LocalRagIndex();
        index.setProjectId(32L);
        index.setChunkCount(1);
        index.setChunks(Arrays.asList(chunk));
        String legacyJson = com.alibaba.fastjson2.JSON.toJSONString(index);
        java.nio.file.Files.createDirectories(store.indexPath(32L).getParent());
        java.nio.file.Files.write(store.indexPath(32L),
                legacyJson.getBytes(java.nio.charset.StandardCharsets.UTF_8));

        LocalRagIndex loaded = newStore().load(32L);
        assertNotNull(loaded);
        assertNotNull(loaded.getChunks().get(0).getEmbedding(), "v1 内嵌向量应原样可用");
    }
}
