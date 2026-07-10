package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CallGraphCacheServiceTest {

    @Mock
    private ProjectConfigRepository projectConfigRepository;

    @Mock
    private MethodRepository methodRepository;

    @Mock
    private CallGraphRuntimeConfig callGraphRuntimeConfig;

    @InjectMocks
    private CallGraphCacheService callGraphCacheService;

    @BeforeEach
    void enableReuse() {
        ReflectionTestUtils.setField(callGraphCacheService, "reuseEnabled", true);
    }

    @Test
    void canReuseCallGraph_whenShaMatchesAndGraphExists() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256(CallGraphCacheService.buildCallGraphFingerprint("abc123", 1, config));
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(callGraphRuntimeConfig.resolvedUnpackMaxDepth()).thenReturn(1);
        when(methodRepository.countMethodsByProjectId(1L)).thenReturn(42L);

        assertTrue(callGraphCacheService.canReuseCallGraph(1L, "ABC123"));
    }

    @Test
    void canReuseCallGraph_falseWhenShaDiffers() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("old");
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(callGraphRuntimeConfig.resolvedUnpackMaxDepth()).thenReturn(1);

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "new"));
    }

    @Test
    void canReuseCallGraph_falseWhenGraphEmpty() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("abc");
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(callGraphRuntimeConfig.resolvedUnpackMaxDepth()).thenReturn(1);
        when(methodRepository.countMethodsByProjectId(1L)).thenReturn(0L);

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "abc"));
    }

    @Test
    void canReuseCallGraph_falseWhenUnpackDepthDiffers() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("abc123:unpack:1");
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(callGraphRuntimeConfig.resolvedUnpackMaxDepth()).thenReturn(2);

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "ABC123"));
    }

    @Test
    void buildCallGraphFingerprintFitsExpandedColumn() {
        String sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        String fingerprint = CallGraphCacheService.buildCallGraphFingerprint(sha, 10);

        assertEquals(74, fingerprint.length());
        assertTrue(fingerprint.length() <= 96);
        assertEquals(sha + ":unpack:10", fingerprint);
    }

    @Test
    void markCallGraphBuiltStoresFingerprintWithUnpackDepth() {
        ProjectConfig config = new ProjectConfig();
        when(projectConfigRepository.findByProjectId(3L)).thenReturn(config);
        when(callGraphRuntimeConfig.resolvedUnpackMaxDepth()).thenReturn(2);

        callGraphCacheService.markCallGraphBuilt(
                3L, "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789");

        assertEquals(CallGraphCacheService.buildCallGraphFingerprint(
                        "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789", 2, config),
                config.getCallGraphContentSha256());
        verify(projectConfigRepository).save(config);
    }

    @Test
    void invalidateCallGraph_clearsStoredSha() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("abc");
        when(projectConfigRepository.findByProjectId(9L)).thenReturn(config);

        callGraphCacheService.invalidateCallGraph(9L);

        verify(projectConfigRepository).save(config);
        assertTrue(config.getCallGraphContentSha256() == null);
    }
}
