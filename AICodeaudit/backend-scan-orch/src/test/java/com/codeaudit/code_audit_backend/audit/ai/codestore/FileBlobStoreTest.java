package com.codeaudit.code_audit_backend.audit.ai.codestore;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 文件后端契约:内容寻址写读、幂等(重复 put 同键)、缺失返回 null、项目删除清目录。
 */
class FileBlobStoreTest {

    @TempDir
    Path tempDir;

    private FileBlobStore newStore() {
        return new FileBlobStore(tempDir.toString());
    }

    @Test
    void putText_returnsShaKeyAndReadsBack() {
        FileBlobStore store = newStore();
        String key = store.putText(7L, "func DoWork() {}");
        assertEquals(64, key.length());
        assertTrue(store.containsText(7L, key));
        assertEquals("func DoWork() {}", store.getText(7L, key));
        assertEquals("file", store.backend());
    }

    @Test
    void putText_isIdempotent_sameKeyNoDuplicate() {
        FileBlobStore store = newStore();
        String k1 = store.putText(7L, "same-content");
        String k2 = store.putText(7L, "same-content");
        assertEquals(k1, k2);
        // 目录下只落一个对象文件(sharded 目录)
        assertEquals(1, countBlobs(7L));
    }

    @Test
    void getText_returnsNullForMissingOrEmptyKey() {
        FileBlobStore store = newStore();
        assertNull(store.getText(7L, SignatureKeys.sha256Hex("absent")));
        assertNull(store.getText(7L, ""));
        assertNull(store.getText(7L, null));
        assertFalse(store.containsText(7L, SignatureKeys.sha256Hex("absent")));
    }

    @Test
    void deleteProject_removesWholePrefixAndOnlyThatProject() {
        FileBlobStore store = newStore();
        String k7 = store.putText(7L, "project-seven");
        String k8 = store.putText(8L, "project-eight");
        store.deleteProject(7L);
        assertFalse(store.containsText(7L, k7));
        assertTrue(store.containsText(8L, k8));
        assertFalse(Files.isDirectory(tempDir.resolve("code-store").resolve("7")));
    }

    @Test
    void putText_rejectsNullText() {
        FileBlobStore store = newStore();
        boolean threw = false;
        try {
            store.putText(7L, null);
        } catch (ContentBlobStore.BlobStoreException expected) {
            threw = true;
        }
        assertTrue(threw);
    }

    private int countBlobs(long projectId) {
        Path dir = tempDir.resolve("code-store").resolve(String.valueOf(projectId));
        final int[] count = {0};
        try (java.util.stream.Stream<Path> walk = Files.walk(dir)) {
            walk.forEach(p -> {
                if (Files.isRegularFile(p) && p.getFileName().toString().length() == 64) {
                    count[0]++;
                }
            });
        } catch (Exception e) {
            return -1;
        }
        return count[0];
    }
}
