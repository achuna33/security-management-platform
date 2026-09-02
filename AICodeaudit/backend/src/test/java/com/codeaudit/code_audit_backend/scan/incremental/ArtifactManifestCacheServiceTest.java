package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.model.ArtifactManifestCache;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.ArtifactManifestCacheRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ArtifactManifestCacheServiceTest {

    @Mock
    private ArtifactManifestCacheRepository cacheRepository;
    @Mock
    private ArtifactManifestService artifactManifestService;
    @Mock
    private IncrementalScanRuntimeMetrics runtimeMetrics;

    private ArtifactManifestCacheService cacheService;

    @BeforeEach
    void setUp() {
        cacheService = new ArtifactManifestCacheService(
                cacheRepository,
                artifactManifestService,
                new ObjectMapper(),
                runtimeMetrics);
    }

    @Test
    void getOrBuild_persistsCompressedManifestAndReusesIt(@TempDir Path tempDir) throws Exception {
        Path artifact = Files.createFile(tempDir.resolve("artifact.zip"));
        AuditTask task = new AuditTask();
        task.setId(20L);
        task.setArtifactSha256(repeat('a', 64));

        Map<String, String> built = new TreeMap<String, String>();
        built.put("src/Main.java", repeat('c', 64));
        built.put("pom.xml", repeat('d', 64));

        AtomicReference<ArtifactManifestCache> stored = new AtomicReference<ArtifactManifestCache>();
        when(artifactManifestService.cacheProfileKey(Collections.emptyList()))
                .thenReturn(repeat('b', 64));
        when(artifactManifestService.buildManifest(artifact, Collections.emptyList()))
                .thenReturn(built);
        when(cacheRepository.findByArtifactSha256AndProfileKey(repeat('a', 64), repeat('b', 64)))
                .thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        when(cacheRepository.save(any(ArtifactManifestCache.class))).thenAnswer(invocation -> {
            ArtifactManifestCache row = invocation.getArgument(0);
            row.setId(1L);
            stored.set(row);
            return row;
        });

        Map<String, String> first = cacheService.getOrBuild(task, artifact, Collections.emptyList());
        Map<String, String> second = cacheService.getOrBuild(task, artifact, Collections.emptyList());

        assertEquals(built, first);
        assertEquals(built, second);
        assertEquals(2, stored.get().getEntryCount().intValue());
        verify(artifactManifestService, times(1))
                .buildManifest(artifact, Collections.emptyList());
        verify(cacheRepository, times(1)).save(any(ArtifactManifestCache.class));
    }

    @Test
    void loadCached_deletesCorruptPayloadAndReturnsMiss() {
        AuditTask task = new AuditTask();
        task.setId(21L);
        task.setArtifactSha256(repeat('a', 64));
        ArtifactManifestCache corrupt = new ArtifactManifestCache();
        corrupt.setManifestPayload(new byte[]{1, 2, 3});
        corrupt.setEntryCount(1);

        when(artifactManifestService.cacheProfileKey(Collections.emptyList()))
                .thenReturn(repeat('b', 64));
        when(cacheRepository.findByArtifactSha256AndProfileKey(repeat('a', 64), repeat('b', 64)))
                .thenReturn(Optional.of(corrupt));

        assertFalse(cacheService.loadCached(task, Collections.emptyList()).isPresent());
        verify(cacheRepository).delete(corrupt);
    }

    private String repeat(char value, int count) {
        StringBuilder result = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            result.append(value);
        }
        return result.toString();
    }
}
