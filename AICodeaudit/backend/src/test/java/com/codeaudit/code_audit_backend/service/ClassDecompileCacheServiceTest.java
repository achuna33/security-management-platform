package com.codeaudit.code_audit_backend.service;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class ClassDecompileCacheServiceTest {

    @Test
    void getOrDecompile_reusesCachedResultForSameArtifactAndEntry() {
        final AtomicInteger invoked = new AtomicInteger(0);
        ClassDecompileCacheService service = new ClassDecompileCacheService(256L) {
            @Override
            protected String doDecompile(byte[] classBytes, String entryName) {
                invoked.incrementAndGet();
                return "decompiled:" + entryName;
            }
        };

        byte[] bytes = "same-class".getBytes(StandardCharsets.UTF_8);
        String first = service.getOrDecompile("artifact-a.jar", "com/example/A.class", bytes);
        String second = service.getOrDecompile("artifact-a.jar", "com/example/A.class", bytes);

        assertEquals(first, second);
        assertEquals(1, invoked.get());
    }

    @Test
    void buildCacheKey_distinguishesDifferentArtifacts() {
        ClassDecompileCacheService service = new ClassDecompileCacheService(256L);
        byte[] bytes = "same-class".getBytes(StandardCharsets.UTF_8);

        String keyA = service.buildCacheKey("artifact-a.jar", "com/example/A.class", bytes);
        String keyB = service.buildCacheKey("artifact-b.jar", "com/example/A.class", bytes);

        assertNotEquals(keyA, keyB);
    }

    @Test
    void buildCacheKey_distinguishesCompanionClassContext() {
        ClassDecompileCacheService service = new ClassDecompileCacheService(256L);
        byte[] bytes = "outer-class".getBytes(StandardCharsets.UTF_8);

        String withoutCompanion = service.buildCacheKey(
                "artifact-a.jar", "com/example/A.class", bytes);
        String withCompanion = service.buildCacheKey(
                "artifact-a.jar",
                "com/example/A.class",
                bytes,
                Collections.singletonMap(
                        "com/example/A$1.class",
                        "inner-class".getBytes(StandardCharsets.UTF_8)));

        assertNotEquals(withoutCompanion, withCompanion);
    }
}
