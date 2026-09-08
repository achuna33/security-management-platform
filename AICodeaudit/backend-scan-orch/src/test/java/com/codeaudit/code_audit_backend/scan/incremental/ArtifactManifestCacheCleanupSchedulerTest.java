package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doThrow;

@ExtendWith(MockitoExtension.class)
class ArtifactManifestCacheCleanupSchedulerTest {

    @Mock
    private ArtifactManifestCacheService cacheService;
    @Mock
    private IncrementalScanRuntimeMetrics runtimeMetrics;

    private ArtifactManifestCacheCleanupScheduler scheduler;

    @BeforeEach
    void setUp() {
        scheduler = new ArtifactManifestCacheCleanupScheduler(cacheService, runtimeMetrics);
        ReflectionTestUtils.setField(scheduler, "retentionDays", 90);
    }

    @Test
    void cleanupDeletesExpiredRowsAndRecordsMetrics() {
        ReflectionTestUtils.setField(scheduler, "cleanupEnabled", true);
        when(cacheService.deleteExpired(90)).thenReturn(4);

        scheduler.cleanup();

        verify(cacheService).deleteExpired(90);
        verify(runtimeMetrics).recordManifestCleanup(4, true);
    }

    @Test
    void cleanupDisabledDoesNothing() {
        ReflectionTestUtils.setField(scheduler, "cleanupEnabled", false);

        scheduler.cleanup();

        verify(cacheService, never()).deleteExpired(90);
    }

    @Test
    void cleanupFailureIsRecordedWithoutEscapingScheduler() {
        ReflectionTestUtils.setField(scheduler, "cleanupEnabled", true);
        doThrow(new IllegalStateException("database unavailable"))
                .when(cacheService).deleteExpired(90);

        scheduler.cleanup();

        verify(runtimeMetrics).recordManifestCleanup(0, false);
    }
}
