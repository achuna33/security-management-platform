package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CallGraphCacheServiceTest {

    @Mock
    private ProjectConfigRepository projectConfigRepository;
    @Mock
    private MethodRepository methodRepository;
    @Mock
    private CallGraphSemanticProfileProvider semanticProfileProvider;

    private CallGraphCacheService callGraphCacheService;
    private ObjectMapper objectMapper;

    @BeforeEach
    void enableReuse() {
        objectMapper = new ObjectMapper();
        callGraphCacheService = new CallGraphCacheService(
                projectConfigRepository, methodRepository, semanticProfileProvider, objectMapper);
        ReflectionTestUtils.setField(callGraphCacheService, "reuseEnabled", true);
    }

    @Test
    void canReuseCallGraph_whenFingerprintMetadataAndGraphAreComplete() throws Exception {
        ProjectConfig config = reusableConfig("abc123", profile("AST", "schema-2"), completeStats());
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(semanticProfileProvider.resolve(nullable(ScanOptions.class), any(ProjectConfig.class)))
                .thenReturn(profile("AST", "schema-2"));
        when(methodRepository.countMethodsByProjectId(1L)).thenReturn(42L);

        assertTrue(callGraphCacheService.canReuseCallGraph(1L, "ABC123"));
    }

    @Test
    void canReuseCallGraph_falseWhenArtifactDiffers() throws Exception {
        ProjectConfig config = reusableConfig("old", profile("AST", "schema-2"), completeStats());
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(semanticProfileProvider.resolve(nullable(ScanOptions.class), any(ProjectConfig.class)))
                .thenReturn(profile("AST", "schema-2"));

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "new"));
    }

    @Test
    void canReuseCallGraph_falseWhenGraphEmpty() throws Exception {
        ProjectConfig config = reusableConfig("abc", profile("AST", "schema-2"), completeStats());
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(semanticProfileProvider.resolve(nullable(ScanOptions.class), any(ProjectConfig.class)))
                .thenReturn(profile("AST", "schema-2"));
        when(methodRepository.countMethodsByProjectId(1L)).thenReturn(0L);

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "abc"));
    }

    @Test
    void canReuseCallGraph_rejectsLegacyFingerprintEvenWhenArtifactMatches() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("abc123:unpack:1:cfg:00000000");
        config.setCallGraphCacheMetadataJson("{}");
        config.setCallGraphBuildStatus(CallGraphBuildStateService.STATUS_SUCCESS);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "ABC123"));
    }

    @Test
    void canReuseCallGraph_rejectsMissingOrPartialMetadata() throws Exception {
        CallGraphSemanticProfile profile = profile("AST", "schema-2");
        ProjectConfig missing = new ProjectConfig();
        missing.setCallGraphContentSha256(CallGraphCacheService.buildCallGraphFingerprint("abc", profile));
        missing.setCallGraphBuildStatus(CallGraphBuildStateService.STATUS_SUCCESS);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(missing);
        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "abc"));

        CallGraphCacheMetadata partial = CallGraphCacheMetadata.complete(profile, completeStats());
        partial.setComplete(false);
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256(CallGraphCacheService.buildCallGraphFingerprint("abc", profile));
        config.setCallGraphCacheMetadataJson(objectMapper.writeValueAsString(partial));
        config.setCallGraphBuildStatus(CallGraphBuildStateService.STATUS_SUCCESS);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(semanticProfileProvider.resolve(nullable(ScanOptions.class), any(ProjectConfig.class)))
                .thenReturn(profile);

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "abc"));
    }

    @Test
    void canReuseCallGraph_falseWhenSemanticProfileChanges() throws Exception {
        ProjectConfig config = reusableConfig("abc", profile("AST", "schema-2"), completeStats());
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(semanticProfileProvider.resolve(nullable(ScanOptions.class), any(ProjectConfig.class)))
                .thenReturn(profile("JavaParser", "schema-3"));

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "abc"));
    }

    @Test
    void canReuseCallGraph_falseWhenBuildStateIsNotSuccess() throws Exception {
        ProjectConfig config = reusableConfig("abc123", profile("AST", "schema-2"), completeStats());
        config.setCallGraphBuildStatus(CallGraphBuildStateService.STATUS_FAILED);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);

        assertFalse(callGraphCacheService.canReuseCallGraph(1L, "ABC123"));
    }

    @Test
    void versionedFingerprintFitsExpandedColumn() {
        String sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        String fingerprint = CallGraphCacheService.buildCallGraphFingerprint(
                sha, profile("AST", "schema-2"));

        assertEquals(70, fingerprint.length());
        assertTrue(fingerprint.length() <= 96);
        assertTrue(fingerprint.startsWith("cg:v2:"));
    }

    @Test
    void fingerprintIncludesGraphBuilderVersion_soVersionlessLegacyFingerprintInvalidates() {
        // TODO-198 回归：指纹不含建图器版本时，分析器升级后同制品存量图永不重建。
        // 旧口径（无版本入参）指纹必须与新口径不等；GRAPH_BUILDER_VERSION 递增时本断言依然成立。
        CallGraphSemanticProfile profile = profile("AST", "schema-2");
        String legacyVersionless = "cg:v2:" + CallGraphSemanticProfile.sha256(
                "abcdef\n" + profile.getCanonical());

        assertNotEquals(legacyVersionless,
                CallGraphCacheService.buildCallGraphFingerprint("ABCDEF", profile));
    }

    @Test
    void markCompleteCallGraphStoresFingerprintAndMetadata() throws Exception {
        ProjectConfig config = new ProjectConfig();
        CallGraphSemanticProfile profile = profile("AST", "schema-2");
        when(projectConfigRepository.findByProjectId(3L)).thenReturn(config);
        when(semanticProfileProvider.resolve(nullable(ScanOptions.class), any(ProjectConfig.class)))
                .thenReturn(profile);

        boolean recorded = callGraphCacheService.markCallGraphBuiltIfComplete(
                3L, "ABCDEF", completeStats());

        assertTrue(recorded);
        assertEquals(CallGraphCacheService.buildCallGraphFingerprint("ABCDEF", profile),
                config.getCallGraphContentSha256());
        CallGraphCacheMetadata metadata = objectMapper.readValue(
                config.getCallGraphCacheMetadataJson(), CallGraphCacheMetadata.class);
        assertTrue(metadata.isComplete());
        assertEquals(profile.getFingerprint(), metadata.getSemanticProfileFingerprint());
        assertEquals(2, metadata.getTotalFiles());
        assertEquals(CallGraphBuildStateService.STATUS_SUCCESS, config.getCallGraphBuildStatus());
        verify(projectConfigRepository).save(config);
    }

    @Test
    void legacyMarkWithoutStatsCannotCreateReusableBaseline() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("old");
        config.setCallGraphCacheMetadataJson("{}");
        when(projectConfigRepository.findByProjectId(3L)).thenReturn(config);

        assertFalse(callGraphCacheService.markCallGraphBuilt(3L, "ABCDEF"));
        assertNull(config.getCallGraphContentSha256());
        assertNull(config.getCallGraphCacheMetadataJson());
    }

    @Test
    void invalidateCallGraph_clearsStoredFingerprintAndMetadata() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("abc");
        config.setCallGraphCacheMetadataJson("{}");
        when(projectConfigRepository.findByProjectId(9L)).thenReturn(config);

        callGraphCacheService.invalidateCallGraph(9L);

        verify(projectConfigRepository).save(config);
        assertNull(config.getCallGraphContentSha256());
        assertNull(config.getCallGraphCacheMetadataJson());
    }

    @Test
    void incompleteCallGraphClearsFingerprintAndMetadata() {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256("old-fingerprint");
        config.setCallGraphCacheMetadataJson("{}");
        when(projectConfigRepository.findByProjectId(11L)).thenReturn(config);
        CallGraphParseStats stats = new CallGraphParseStats(
                "source", "ast", 2, 1, 0, 1, 10, 4,
                Collections.singletonList("Broken.java"), Collections.<String>emptyList());

        boolean marked = callGraphCacheService.markCallGraphBuiltIfComplete(11L, "abc", stats);

        assertFalse(marked);
        assertNull(config.getCallGraphContentSha256());
        assertNull(config.getCallGraphCacheMetadataJson());
        verify(projectConfigRepository).save(config);
    }

    @Test
    void completeCallGraphIsNotRecordedWhenProjectConfigIsMissing() {
        when(projectConfigRepository.findByProjectId(12L)).thenReturn(null);

        assertFalse(callGraphCacheService.markCallGraphBuiltIfComplete(12L, "abc", completeStats()));
    }

    private ProjectConfig reusableConfig(String sha,
                                         CallGraphSemanticProfile profile,
                                         CallGraphParseStats stats) throws Exception {
        ProjectConfig config = new ProjectConfig();
        config.setCallGraphContentSha256(CallGraphCacheService.buildCallGraphFingerprint(sha, profile));
        config.setCallGraphCacheMetadataJson(objectMapper.writeValueAsString(
                CallGraphCacheMetadata.complete(profile, stats)));
        config.setCallGraphBuildStatus(CallGraphBuildStateService.STATUS_SUCCESS);
        return config;
    }

    private static CallGraphParseStats completeStats() {
        return new CallGraphParseStats(
                "mixed", "AST+ASM", 2, 2, 0, 0, 10, 4,
                Collections.<String>emptyList(), Collections.<String>emptyList());
    }

    private static CallGraphSemanticProfile profile(String algorithm, String schemaVersion) {
        return new CallGraphSemanticProfile(
                algorithm, "parser-2", schemaVersion, "reflection-1", "framework-1",
                "classpath-1", true, 2, true, 12, true, 5, false,
                Arrays.asList("global/generated/"), Arrays.asList("project/target/"));
    }
}
