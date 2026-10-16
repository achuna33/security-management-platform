package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IncrementalScanPlannerTest {

    private static final Long PROJECT_ID = 42L;

    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ArtifactManifestCacheService artifactManifestCacheService;
    @Mock
    private ArtifactDiffService artifactDiffService;
    @Mock
    private IncrementalImpactService incrementalImpactService;
    @Mock
    private CallGraphParseService callGraphParseService;
    @Mock
    private ProjectScanModeService projectScanModeService;
    @Mock
    private ProjectComponentRepository projectComponentRepository;
    @Mock
    private ScanOptionsCodec scanOptionsCodec;
    @Mock
    private IncrementalScanRuntimeMetrics runtimeMetrics;

    private IncrementalScanPlanner planner;
    private CallGraphRuntimeConfig callGraphRuntimeConfig;

    @BeforeEach
    void setUp() {
        callGraphRuntimeConfig = new CallGraphRuntimeConfig(1, "full");
        planner = new IncrementalScanPlanner(
                new IncrementalScanProperties(),
                auditTaskRepository,
                artifactManifestCacheService,
                artifactDiffService,
                incrementalImpactService,
                callGraphParseService,
                projectScanModeService,
                projectComponentRepository,
                scanOptionsCodec,
                runtimeMetrics,
                callGraphRuntimeConfig);
        lenient().when(scanOptionsCodec.decode("scope-default"))
                .thenAnswer(invocation -> scopeOptions("", true, true));
        lenient().when(scanOptionsCodec.decode("scope-blacklist"))
                .thenAnswer(invocation -> scopeOptions("target/generated-sources", true, true));
        // 失配点 = analyzeDependencyCode（SCA 开关不再参与 dependencyCodeAnalysis 指纹）
        lenient().when(scanOptionsCodec.decode("scope-mismatch"))
                .thenAnswer(invocation -> scopeOptions("", false, true));
    }

    @Test
    void plan_missingBaselineArtifact_fallsBackFullWithoutReadingCurrentProjectFileInfo(@TempDir Path tempDir)
            throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setFileUuid("baseline");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(successTask(20L)));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L)).thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.emptyList()))
                .thenReturn(Optional.empty());
        when(callGraphParseService.resolveUploadedArtifactPath("baseline")).thenReturn(null);

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertTrue(plan.getReason().contains("Manifest 缓存均缺失"));
        verify(artifactManifestCacheService, never()).getOrBuild(any(), any(Path.class), any());
    }

    /**
     * T2-10/TODO-149：全局 kill switch 语义锁定——scan.incremental.enabled=false 时
     * 单点强制全量：压过任务显式 incremental 请求，且在任何基线/Manifest/影响面
     * 计算之前短路（一键回退全量，含 IDENTICAL 复用快路径）。
     */
    @Test
    void plan_globalKillSwitchForcesFullBeforeAnyIncrementalWork(@TempDir Path tempDir) throws Exception {
        IncrementalScanProperties disabled = new IncrementalScanProperties();
        disabled.setEnabled(false);
        planner = new IncrementalScanPlanner(
                disabled, auditTaskRepository, artifactManifestCacheService, artifactDiffService,
                incrementalImpactService, callGraphParseService, projectScanModeService,
                projectComponentRepository, scanOptionsCodec, runtimeMetrics, callGraphRuntimeConfig);

        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode(), "kill switch 压过显式 incremental 请求");
        assertTrue(plan.getReason().contains("kill switch"), "回退原因须可辨识（区别于显式 full 请求）: "
                + plan.getReason());
        verify(auditTaskRepository, never()).findById(any());
        verify(artifactManifestCacheService, never()).getOrBuild(any(), any(Path.class), any());
        verify(incrementalImpactService, never()).computeImpact(any(), any());
    }

    @Test
    void plan_firstScanWarmsCurrentManifestWithoutChangingFullScanDecision(@TempDir Path tempDir)
            throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("first.zip"));
        AuditTask target = successTask(20L);
        target.setArtifactSha256(repeat('a', 64));

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(true);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(artifactManifestCacheService.getOrBuild(target, currentArtifact, Collections.emptyList()))
                .thenReturn(Collections.singletonMap("src/Main.java", repeat('b', 64)));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertEquals("项目首次扫描", plan.getReason());
        verify(artifactManifestCacheService)
                .getOrBuild(target, currentArtifact, Collections.emptyList());
    }

    @Test
    void plan_explicitBaseTaskCannotUseCurrentTask(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        options.setBaseTaskId(20L);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(successTask(20L)));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertEquals("无可用基线任务", plan.getReason());
        verify(artifactManifestCacheService, never()).getOrBuild(any(), any(Path.class), any());
    }

    @Test
    void plan_engineSwitchDoesNotReuseBaselineFromAnotherEngine(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask target = successTask(20L);
        target.setEngine("JAVA_DEEP");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "JAVA_DEEP", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenReturn(Optional.empty());

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertEquals("无可用基线任务", plan.getReason());
        verify(auditTaskRepository, never())
                .findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                        PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L);
        verify(artifactManifestCacheService, never()).getOrBuild(any(), any(Path.class), any());
    }

    @Test
    void plan_ruleVersionChangeFallsBackToFullBeforeManifestReuse(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask target = successTask(20L);
        target.setScanOptionsJson("scope-rule-v2");
        AuditTask baseline = successTask(10L);
        baseline.setScanOptionsJson("scope-default");
        ScanOptions targetOptions = scopeOptions("", true, true);
        targetOptions.setRuleSetVersion("rules-v2");
        lenient().when(scanOptionsCodec.decode("scope-rule-v2")).thenReturn(targetOptions);

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L)).thenReturn(Optional.of(baseline));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertTrue(plan.getReason().contains("扫描配置快照不一致"));
        verify(artifactManifestCacheService, never()).getOrBuild(any(), any(Path.class), any());
    }

    @Test
    void plan_prefersParentRevisionOverLatestSuccessfulTask(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask target = successTask(20L);
        target.setParentRevision("parent-sha");
        AuditTask parent = successTask(10L);
        parent.setFileUuid("parent-artifact");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndRevisionAndEngineAndStatusOrderByIdDesc(
                PROJECT_ID, "parent-sha", "INTERNAL", AuditTask.TaskStatus.success)).thenReturn(Optional.of(parent));
        when(artifactManifestCacheService.loadCached(parent, Collections.emptyList()))
                .thenReturn(Optional.empty());
        when(callGraphParseService.resolveUploadedArtifactPath("parent-artifact")).thenReturn(null);

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertTrue(plan.getReason().contains("Manifest 缓存均缺失"));
        verify(auditTaskRepository, never())
                .findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                        PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L);
    }

    @Test
    void plan_prefersSameBranchBeforeLinearFallback(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask target = successTask(30L);
        target.setBranchName("feature/login");
        AuditTask branchBaseline = successTask(12L);
        branchBaseline.setBranchName("feature/login");
        branchBaseline.setFileUuid("branch-artifact");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "feature/login", "INTERNAL", AuditTask.TaskStatus.success, 30L))
                .thenReturn(Optional.of(branchBaseline));
        when(artifactManifestCacheService.loadCached(branchBaseline, Collections.emptyList()))
                .thenReturn(Optional.empty());
        when(callGraphParseService.resolveUploadedArtifactPath("branch-artifact")).thenReturn(null);

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 30L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertTrue(plan.getReason().contains("Manifest 缓存均缺失"));
        verify(auditTaskRepository, never())
                .findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                        PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 30L);
    }

    @Test
    void plan_usesCachedBaselineManifestWhenHistoricalArtifactIsMissing(@TempDir Path tempDir)
            throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setArtifactSha256(repeat('a', 64));
        AuditTask target = successTask(20L);
        target.setArtifactSha256(repeat('b', 64));

        Map<String, String> baselineManifest = new HashMap<String, String>();
        baselineManifest.put("src/Main.java", "old");
        baselineManifest.put("src/A.java", "same-a");
        baselineManifest.put("src/B.java", "same-b");
        baselineManifest.put("pom.xml", "same-pom");
        Map<String, String> currentManifest = new HashMap<String, String>();
        currentManifest.put("src/Main.java", "new");
        currentManifest.put("src/A.java", "same-a");
        currentManifest.put("src/B.java", "same-b");
        currentManifest.put("pom.xml", "same-pom");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L)).thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.emptyList()))
                .thenReturn(Optional.of(baselineManifest));
        when(artifactManifestCacheService.getOrBuild(target, currentArtifact, Collections.emptyList()))
                .thenReturn(currentManifest);

        ArtifactDiffService.ArtifactDiff artifactDiff = new ArtifactDiffService()
                .diff(baselineManifest, currentManifest);
        when(artifactDiffService.diff(baselineManifest, currentManifest)).thenReturn(artifactDiff);
        when(incrementalImpactService.computeImpact(PROJECT_ID, artifactDiff.getChanged()))
                .thenReturn(new IncrementalImpactService.ImpactSet(
                        Collections.<String>emptySet(), Collections.<String>emptySet()));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.INCREMENTAL, plan.getMode());
        assertEquals(10L, plan.getBaselineTaskId());
        verify(callGraphParseService, never()).resolveUploadedArtifactPath(any());
    }

    @Test
    void plan_deleteOnlyChangeForcesFullBecauseItCanChangeTargets(@TempDir Path tempDir)
            throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setArtifactSha256(repeat('a', 64));
        AuditTask target = successTask(20L);
        target.setArtifactSha256(repeat('b', 64));

        Map<String, String> baselineManifest = new HashMap<String, String>();
        baselineManifest.put("src/main/java/com/foo/Deleted.java", "old");
        baselineManifest.put("src/main/java/com/foo/KeepOne.java", "same-1");
        baselineManifest.put("src/main/java/com/foo/KeepTwo.java", "same-2");
        baselineManifest.put("src/main/java/com/foo/KeepThree.java", "same-3");
        Map<String, String> currentManifest = new HashMap<String, String>();
        currentManifest.put("src/main/java/com/foo/KeepOne.java", "same-1");
        currentManifest.put("src/main/java/com/foo/KeepTwo.java", "same-2");
        currentManifest.put("src/main/java/com/foo/KeepThree.java", "same-3");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L)).thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.emptyList()))
                .thenReturn(Optional.of(baselineManifest));
        when(artifactManifestCacheService.getOrBuild(target, currentArtifact, Collections.emptyList()))
                .thenReturn(currentManifest);

        ArtifactDiffService.ArtifactDiff artifactDiff = new ArtifactDiffService()
                .diff(baselineManifest, currentManifest);
        when(artifactDiffService.diff(baselineManifest, currentManifest)).thenReturn(artifactDiff);
        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertTrue(plan.getReason().contains("代码新增或删除"));
    }

    @Test
    void plan_dependencyManifestChangeForcesFullBecauseClasspathChanges(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        AuditTask target = successTask(20L);

        Map<String, String> baselineManifest = new HashMap<String, String>();
        baselineManifest.put("src/main/java/com/foo/App.java", "same-app");
        baselineManifest.put("src/main/java/com/foo/A.java", "same-a");
        baselineManifest.put("src/main/java/com/foo/B.java", "same-b");
        baselineManifest.put("src/main/java/com/foo/C.java", "same-c");
        baselineManifest.put("pom.xml", "old-pom");
        Map<String, String> currentManifest = new HashMap<String, String>();
        currentManifest.put("src/main/java/com/foo/App.java", "same-app");
        currentManifest.put("src/main/java/com/foo/A.java", "same-a");
        currentManifest.put("src/main/java/com/foo/B.java", "same-b");
        currentManifest.put("src/main/java/com/foo/C.java", "same-c");
        currentManifest.put("pom.xml", "new-pom");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L)).thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.emptyList()))
                .thenReturn(Optional.of(baselineManifest));
        when(artifactManifestCacheService.getOrBuild(target, currentArtifact, Collections.emptyList()))
                .thenReturn(currentManifest);

        ArtifactDiffService.ArtifactDiff artifactDiff = new ArtifactDiffService()
                .diff(baselineManifest, currentManifest);
        when(artifactDiffService.diff(baselineManifest, currentManifest)).thenReturn(artifactDiff);
        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertTrue(plan.getReason().contains("依赖/classpath"));
    }

    @Test
    void plan_baselineQueryFailureFallsBackFull(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask target = successTask(20L);

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenThrow(new RuntimeException("missing forced index"));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertEquals("基线任务查询异常，回退全量", plan.getReason());
        verify(artifactManifestCacheService, never()).getOrBuild(any(), any(Path.class), any());
    }

    @Test
    void plan_identicalArtifactAndScopeUsesIdenticalReplay(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setArtifactSha256(repeat('a', 64));
        AuditTask target = successTask(20L);
        target.setArtifactSha256(repeat('a', 64));

        Map<String, String> manifest = new HashMap<String, String>();
        manifest.put("src/Main.java", "hash-1");
        manifest.put("pom.xml", "hash-2");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.emptyList()))
                .thenReturn(Optional.of(manifest));
        when(artifactManifestCacheService.getOrBuild(
                target, currentArtifact, Collections.emptyList()))
                .thenReturn(manifest);

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.IDENTICAL, plan.getMode());
        assertEquals(10L, plan.getBaselineTaskId());
        assertTrue(plan.isIdenticalReplay());
        assertEquals("IDENTICAL", plan.toSummaryMap().get("effectiveMode"));
        assertEquals(null, plan.toSummaryMap().get("fallbackReason"));
    }

    @Test
    void plan_identicalRequiresMatchingArtifactSha256(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setArtifactSha256(repeat('a', 64));
        AuditTask target = successTask(20L);
        target.setArtifactSha256(repeat('b', 64));

        Map<String, String> manifest = new HashMap<String, String>();
        manifest.put("src/Main.java", "hash-1");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.emptyList()))
                .thenReturn(Optional.of(manifest));
        when(artifactManifestCacheService.getOrBuild(
                target, currentArtifact, Collections.emptyList()))
                .thenReturn(manifest);

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertEquals("FULL", plan.toSummaryMap().get("effectiveMode"));
        assertTrue(String.valueOf(plan.toSummaryMap().get("fallbackReason")).contains("制品内容哈希不一致"));
    }

    @Test
    void plan_missingArtifactSha256CannotIdenticalReplay(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setArtifactSha256(null);
        AuditTask target = successTask(20L);
        target.setArtifactSha256(null);

        Map<String, String> manifest = new HashMap<String, String>();
        manifest.put("src/Main.java", "hash-1");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.emptyList()))
                .thenReturn(Optional.of(manifest));
        when(artifactManifestCacheService.getOrBuild(
                target, currentArtifact, Collections.emptyList()))
                .thenReturn(manifest);

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertEquals("FULL", plan.toSummaryMap().get("effectiveMode"));
        assertTrue(plan.getReason().contains("制品内容哈希不一致"));
    }

    @Test
    void plan_scopeMismatchFallsBackFullBeforeManifestComparison(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setScanOptionsJson("scope-default");
        AuditTask target = successTask(20L);
        target.setScanOptionsJson("scope-mismatch");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenReturn(Optional.of(baseline));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        assertTrue(plan.getReason().contains("扫描配置快照不一致"));
        verify(artifactManifestCacheService, never()).getOrBuild(any(), any(Path.class), any());
    }

    @Test
    void plan_passesBlacklistFromScopeSnapshotIntoManifestLookup(@TempDir Path tempDir) throws Exception {
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask baseline = successTask(10L);
        baseline.setArtifactSha256(repeat('a', 64));
        baseline.setScanOptionsJson("scope-blacklist");
        AuditTask target = successTask(20L);
        target.setArtifactSha256(repeat('b', 64));
        target.setScanOptionsJson("scope-blacklist");

        Map<String, String> baselineManifest = new HashMap<String, String>();
        baselineManifest.put("src/Main.java", "old");
        baselineManifest.put("src/A.java", "same-a");
        baselineManifest.put("src/B.java", "same-b");
        baselineManifest.put("pom.xml", "same-pom");
        Map<String, String> currentManifest = new HashMap<String, String>();
        currentManifest.put("src/Main.java", "new");
        currentManifest.put("src/A.java", "same-a");
        currentManifest.put("src/B.java", "same-b");
        currentManifest.put("pom.xml", "same-pom");

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenReturn(Optional.of(baseline));
        when(artifactManifestCacheService.loadCached(baseline, Collections.singletonList("target/generated-sources")))
                .thenReturn(Optional.of(baselineManifest));
        when(artifactManifestCacheService.getOrBuild(
                target, currentArtifact, Collections.singletonList("target/generated-sources")))
                .thenReturn(currentManifest);

        ArtifactDiffService.ArtifactDiff artifactDiff = new ArtifactDiffService()
                .diff(baselineManifest, currentManifest);
        when(artifactDiffService.diff(baselineManifest, currentManifest)).thenReturn(artifactDiff);
        when(incrementalImpactService.computeImpact(PROJECT_ID, artifactDiff.getChanged()))
                .thenReturn(new IncrementalImpactService.ImpactSet(
                        Collections.<String>emptySet(), Collections.<String>emptySet()));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.INCREMENTAL, plan.getMode());
    }

    @Test
    void plan_chatSnapshotTaskNeverServesAsBaseline(@TempDir Path tempDir) throws Exception {
        // TODO-114：对话 SCA 快照任务（0 条 SAST 数据）即使混进基线候选（模拟查询层遗漏），
        // isEligibleBaseline 闸门也必须拒绝——快照作增量基线会把增量比对错判为全量变更
        Path currentArtifact = Files.createFile(tempDir.resolve("current.zip"));
        AuditTask snapshot = successTask(10L);
        snapshot.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectScanModeService.isFirstScan(PROJECT_ID)).thenReturn(false);
        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(successTask(20L)));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "INTERNAL", AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, 20L))
                .thenReturn(Optional.of(snapshot));

        IncrementalScanPlan plan = planner.plan(PROJECT_ID, 20L, currentArtifact, options, "ci");

        assertEquals(IncrementalScanMode.FULL, plan.getMode());
        verify(artifactManifestCacheService, never()).loadCached(any(), any());
    }

    private AuditTask successTask(Long id) {
        Project project = new Project();
        project.setId(PROJECT_ID);
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setStatus(AuditTask.TaskStatus.success);
        task.setScanOptionsJson("scope-default");
        return task;
    }

    private ScanOptions scopeOptions(String blacklist,
                                     boolean scanDependencies,
                                     boolean scanComponentVulnerabilities) {
        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);
        options.setScanDependencies(scanDependencies);
        options.setScanComponentVulnerabilities(scanComponentVulnerabilities);
        options.setAnalyzeDependencyCode(scanDependencies);
        options.setUnzipFileBlacklist(blacklist);
        options.setRuleSetVersion("rules-v1");
        options.setAnalysisModelVersion("model-v1");
        options.setCallGraphSemanticVersion("graph-v1");
        return options;
    }

    private String repeat(char value, int count) {
        StringBuilder result = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            result.append(value);
        }
        return result.toString();
    }
}
