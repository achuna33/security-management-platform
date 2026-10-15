package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CallGraphBuildStateServiceTest {

    @Mock
    private ProjectConfigRepository projectConfigRepository;

    @InjectMocks
    private CallGraphBuildStateService service;

    @Test
    void markRunningClearsReuseFingerprintAndRecordsBuildId() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("old");
        config.setCallGraphCacheMetadataJson("{}");
        when(projectConfigRepository.findByProjectId(7L)).thenReturn(config);

        service.markRunning(7L, "build-1");

        assertEquals(CallGraphBuildStateService.STATUS_RUNNING, config.getCallGraphBuildStatus());
        assertEquals("build-1", config.getCallGraphBuildId());
        assertNull(config.getCallGraphContentSha256());
        assertNull(config.getCallGraphCacheMetadataJson());
        assertNull(config.getCallGraphBuildError());
        assertTrue(config.getCallGraphBuildStartedAt() != null);
        verify(projectConfigRepository).save(config);
    }

    @Test
    void markFinishedUsesPartialWhenParseStatsAreIncomplete() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("old");
        config.setCallGraphCacheMetadataJson("{}");
        when(projectConfigRepository.findByProjectId(7L)).thenReturn(config);
        CallGraphParseStats stats = new CallGraphParseStats(
                "source", "AST", 2, 1, 0, 1, 3, 2,
                Collections.singletonList("Broken.java"), Collections.<String>emptyList());

        service.markFinished(7L, "build-2", stats);

        assertEquals(CallGraphBuildStateService.STATUS_PARTIAL, config.getCallGraphBuildStatus());
        assertEquals("build-2", config.getCallGraphBuildId());
        assertTrue(config.getCallGraphBuildError().contains("不完整"));
        assertTrue(config.getCallGraphBuildFinishedAt() != null);
        assertNull(config.getCallGraphContentSha256());
        assertNull(config.getCallGraphCacheMetadataJson());
        verify(projectConfigRepository).save(config);
    }

    @Test
    void markFailedClearsReuseFingerprintAndStoresReason() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("old");
        config.setCallGraphCacheMetadataJson("{}");
        when(projectConfigRepository.findByProjectId(7L)).thenReturn(config);

        service.markFailed(7L, "build-3", new IllegalStateException("neo4j down"));

        assertEquals(CallGraphBuildStateService.STATUS_FAILED, config.getCallGraphBuildStatus());
        assertEquals("build-3", config.getCallGraphBuildId());
        assertNull(config.getCallGraphContentSha256());
        assertNull(config.getCallGraphCacheMetadataJson());
        assertEquals("neo4j down", config.getCallGraphBuildError());
        assertTrue(config.getCallGraphBuildFinishedAt() != null);
        verify(projectConfigRepository).save(config);
    }

    @Test
    void markEvictedSetsEvictedStatusAndClearsFingerprint() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("old");
        config.setCallGraphCacheMetadataJson("{}");
        when(projectConfigRepository.findByProjectId(7L)).thenReturn(config);

        service.markEvicted(7L, "项目超过 90 天无扫描活动");

        assertEquals(CallGraphBuildStateService.STATUS_EVICTED, config.getCallGraphBuildStatus());
        assertNull(config.getCallGraphContentSha256());
        assertNull(config.getCallGraphCacheMetadataJson());
        assertEquals("项目超过 90 天无扫描活动", config.getCallGraphBuildError());
        assertTrue(config.getCallGraphBuildFinishedAt() != null);
        verify(projectConfigRepository).save(config);
    }
}
