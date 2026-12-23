package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.AnalysisHandle;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisRunService;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.PhpStaticAnalysisEngine;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.worker.PhpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.audit.php.PhpFrameworkProfile;
import com.codeaudit.code_audit_backend.audit.php.PhpProjectDetectionResult;
import com.codeaudit.code_audit_backend.audit.php.PhpProjectDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.scan.ArtifactSimpleDetectorScanService;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * PHP_SAST 引擎双路径测试（M1.5 接线 + §10.1 降级红线）。
 */
class PhpStaticAnalysisEngineTest {

    @TempDir
    Path tempDir;

    private ArtifactSimpleDetectorScanService detectorScanService;
    private VulnerabilityService vulnerabilityService;
    private AnalysisRunService analysisRunService;
    private PhpProjectDetector phpProjectDetector;
    private PhpAnalysisWorkerClient workerClient;
    private PhpCallGraphPersistenceService callGraphPersistenceService;
    private PhpFindingPersistenceService findingPersistenceService;
    private PhpFindingBaselineService baselineService;
    private com.codeaudit.code_audit_backend.service.SastRuleService sastRuleService;
    private PhpStaticAnalysisEngine engine;

    @BeforeEach
    void setUp() {
        detectorScanService = mock(ArtifactSimpleDetectorScanService.class);
        vulnerabilityService = mock(VulnerabilityService.class);
        analysisRunService = mock(AnalysisRunService.class);
        phpProjectDetector = mock(PhpProjectDetector.class);
        workerClient = mock(PhpAnalysisWorkerClient.class);
        callGraphPersistenceService = mock(PhpCallGraphPersistenceService.class);
        findingPersistenceService = mock(PhpFindingPersistenceService.class);
        baselineService = mock(PhpFindingBaselineService.class);
        sastRuleService = mock(com.codeaudit.code_audit_backend.service.SastRuleService.class);
        when(baselineService.filterFindings(any(), anyList()))
                .thenAnswer(invocation -> new PhpFindingBaselineService.BaselineFilterResult(
                        invocation.getArgument(1), 0));
        when(sastRuleService.getRulesByLanguage(any())).thenReturn(java.util.Collections.emptyList());
        engine = new PhpStaticAnalysisEngine(
                detectorScanService,
                vulnerabilityService,
                analysisRunService,
                phpProjectDetector,
                workerClient,
                new PhpFactImportService(),
                callGraphPersistenceService,
                findingPersistenceService,
                baselineService,
                mock(PhpGraphCandidateService.class),
                sastRuleService);
    }

    // ---------------------------------------------------------------- 能力声明（GO-003）

    @Test
    void capabilitiesDeclareAnalysisLevelAndDisclaimPrecision() {
        // 此前 PHP 是唯一不声明 analysisLevel 的 worker 引擎（读出为 null）；精度口径与 Go / Python 一致
        com.codeaudit.code_audit_backend.analysis.AnalysisCapabilities caps = engine.capabilities();
        assertEquals("AST_HEURISTIC", caps.getAnalysisLevel());
        assertFalse(caps.isPointsTo());
        assertFalse(caps.isContextSensitive());
        assertFalse(caps.isFieldSensitive());
        assertFalse(caps.isBytecodeAnalysis());
        assertTrue(caps.isSourceAnalysis());
        assertTrue(caps.getLanguages().contains("php"));
    }

    // ---------------------------------------------------------------- Worker 主链路

    @Test
    void workerPathPersistsGraphAndFindingsWithRealRuleCodes() throws IOException {
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any()))
                .thenReturn(PhpFactImportServiceTest.cannedFacts());
        // 落图与 graph 构建委托真实实现（mock 会吞掉 buildGraph）
        PhpFactsIndex index = new PhpFactImportService()
                .importFacts(PhpFactImportServiceTest.cannedFacts());
        Map<String, Object> graph = newGraphStub();
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(graph);
        when(findingPersistenceService.persistDetailed(any(), any()))
                .thenReturn(persistStats(1, 1, 1));

        AnalysisHandle handle = engine.submit(request(artifact));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertNotNull(result.getCallGraph());
        assertEquals(1, result.getFindings().size());
        UnifiedFinding finding = result.getFindings().get(0);
        assertEquals("php-sql-injection-raw-query", finding.getRuleCode());
        assertEquals(com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN,
                finding.getProofStatus());
        assertEquals(1.0D, finding.getConfidenceScore(), 0.0001D);
        assertEquals(2, finding.getEvidence().size());
        // legacy 分组：按 ruleCode 分组的位置键（非合成规则 ID）
        assertEquals(1, result.getLegacyRuleResults().size());
        assertTrue(result.getLegacyRuleResults().values().iterator().next().get(0)
                .containsKey("ruleCode"));
        verify(callGraphPersistenceService).persist(eq(34L), anyString(), eq(graph), any());
        verify(findingPersistenceService).persistDetailed(any(), eq(result));
        // 主链路不触碰正则检测器与直接漏洞落库（§10.1 反向验证）
        verify(detectorScanService, never()).scanAndCollect(any(), any(Path.class), any(), anyList());
        verify(vulnerabilityService, never()).addVulnerabilityReturnId(any(), any());
        assertEquals("php-analysis-worker/1", result.getAnalyzerVersion());
        assertEquals(index.getSchemaVersion(), "php-facts-v1");
    }

    @Test
    void workerPathCarriesStrictNativeAuthorizationFactsIntoAnalysisResult() throws Exception {
        Path artifact = tempDir.resolve("src"); Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        Path fixture = java.nio.file.Paths.get(System.getProperty("contract.dir", "../contracts/worker-v1/fixtures"), "analysis-result.php-authorization.json");
        Map<String, Object> envelope = mapper.readValue(Files.readAllBytes(fixture), Map.class);
        Map<String, Object> facts = new java.util.LinkedHashMap<>(PhpFactImportServiceTest.cannedFacts());
        facts.put("businessRelationFacts", envelope.get("businessRelationFacts"));
        when(workerClient.analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any())).thenReturn(facts);
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(findingPersistenceService.persistDetailed(any(), any())).thenReturn(persistStats(1, 1, 1));
        AnalysisHandle handle = engine.submit(request(artifact));
        assertEquals(AnalysisState.COMPLETED, handle.getState());
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals(mapper.valueToTree(envelope.get("businessRelationFacts")), mapper.valueToTree(result.getBusinessRelationFacts()));
        assertEquals("php-laravel-eloquent-facts/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertNotNull(result.getCallGraph());
    }

    @Test
    void workerFailureFallsBackWithRedLineDecorations() throws IOException {
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyze(any(Path.class), anyString(), any(), any(), any(), any()))
                .thenThrow(new IOException("worker crashed"));
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setType("SQL_INJECTION");
        dto.setSeverity("critical");
        dto.setFile("index.php");
        dto.setLine("5");
        dto.setDescription("PHP SQL 注入");
        when(detectorScanService.scanAndCollect(any(), any(Path.class), any(), anyList()))
                .thenAnswer(invocation -> {
                    @SuppressWarnings("unchecked")
                    List<VulnerabilityDTO> findings =
                            (List<VulnerabilityDTO>) invocation.getArgument(3);
                    findings.add(dto);
                    return 1;
                });

        AnalysisHandle handle = engine.submit(request(artifact));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        ArgumentCaptor<VulnerabilityDTO> captor = ArgumentCaptor.forClass(VulnerabilityDTO.class);
        verify(vulnerabilityService).addVulnerabilityReturnId(captor.capture(), eq(99L));
        VulnerabilityDTO persisted = captor.getValue();
        // §10.1 红线：降级产物 hit=false、severity 封顶、标注 degraded=regex
        assertEquals(Boolean.FALSE, persisted.getHit());
        assertEquals("medium", persisted.getSeverity());
        assertTrue(persisted.getDescription().contains("degraded=regex"));

        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals("PATTERN", result.getAnalysisLevel());
        assertNotNull(result.getDegradedReason());
        boolean hasFallbackWarning = false;
        for (AnalysisWarning warning : result.getWarnings()) {
            if ("PHP_SAST_COMPAT_FALLBACK".equals(warning.getCode())) {
                hasFallbackWarning = true;
            }
        }
        assertTrue(hasFallbackWarning, "降级必须带 PHP_SAST_COMPAT_FALLBACK 警告");
        // 红线：不合成调用图，且不走 finding persistence projector
        assertTrue(result.getCallGraph() == null || result.getCallGraph().isEmpty());
        verify(findingPersistenceService, never()).persistDetailed(any(), any());
    }

    @Test
    void workerPathDoesNotCreatePhpWorkerArtifactDirsForZip() throws IOException {
        Path zip = tempDir.resolve("app.zip");
        Files.write(zip, new byte[] { 'P', 'K', 3, 4 });
        java.nio.file.Path sysTmp = java.nio.file.Paths.get(System.getProperty("java.io.tmpdir"));
        java.util.Set<String> before = listPhpWorkerArtifactNames(sysTmp);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyze(eq(zip), eq("LARAVEL"), any(), any(), any(), any()))
                .thenReturn(PhpFactImportServiceTest.cannedFacts());
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(findingPersistenceService.persistDetailed(any(), any()))
                .thenReturn(persistStats(1, 1, 1));

        AnalysisHandle handle = engine.submit(request(zip));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        verify(workerClient).analyze(eq(zip), eq("LARAVEL"), any(), any(), any(), any());
        java.util.Set<String> created = listPhpWorkerArtifactNames(sysTmp);
        created.removeAll(before);
        assertTrue(created.isEmpty(), "engine must not unzip into php-worker-artifact-* : " + created);
        assertFalse(Files.exists(tempDir.resolve("php-worker-artifact-spy")));
    }

    private static java.util.Set<String> listPhpWorkerArtifactNames(Path dir) throws IOException {
        java.util.Set<String> names = new java.util.HashSet<String>();
        if (!Files.isDirectory(dir)) {
            return names;
        }
        try (java.nio.file.DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "php-worker-artifact-*")) {
            for (Path path : stream) {
                names.add(path.getFileName().toString());
            }
        }
        return names;
    }

    @Test
    void workerDisabledRunsDegradedScan() throws IOException {
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(false);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(detectorScanService.scanAndCollect(any(), any(Path.class), any(), anyList()))
                .thenReturn(0);

        AnalysisHandle handle = engine.submit(request(artifact));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals("PATTERN", result.getAnalysisLevel());
        assertTrue(result.getFindings().isEmpty());
        verify(workerClient, never()).analyze(any(Path.class), anyString(), any(), any(), any(), any());
        verify(callGraphPersistenceService, never()).persist(any(), anyString(), any(), any());
    }

    @Test
    void ruleGatingFiltersDisabledAndOverridesSeverity() throws IOException {
        // sast_rules(language=php) 治理真实生效：停用规则过滤 + 级别覆盖
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        Map<String, Object> facts = PhpFactImportServiceTest.cannedFacts();
        facts.put("findings", java.util.Arrays.asList(
                PhpFactImportServiceTest.findingRow(), // php-sql-injection-raw-query
                disabledFindingRow(),
                severityOverrideFindingRow()));
        when(workerClient.analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any())).thenReturn(facts);
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(findingPersistenceService.persistDetailed(any(), any()))
                .thenAnswer(invocation -> {
                    AnalysisResult result = invocation.getArgument(1);
                    int size = result.getFindings().size();
                    return persistStats(size, size, size);
                });
        com.codeaudit.code_audit_backend.entity.SastRule sqlRule =
                new com.codeaudit.code_audit_backend.entity.SastRule();
        sqlRule.setRuleName("php-sql-injection-raw-query");
        sqlRule.setSeverity("medium");
        sqlRule.setEnabled(true);
        com.codeaudit.code_audit_backend.entity.SastRule ssrfRule =
                new com.codeaudit.code_audit_backend.entity.SastRule();
        ssrfRule.setRuleName("php-ssrf");
        ssrfRule.setEnabled(false);
        when(sastRuleService.getRulesByLanguage(eq("php")))
                .thenReturn(java.util.Arrays.asList(sqlRule, ssrfRule));

        AnalysisHandle handle = engine.submit(request(artifact));

        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        // 3 条 worker findings → 2 条保留：ssrf 被停用过滤；sql 规则级别 high→MEDIUM 覆盖（TODO-174 权威大写）
        assertEquals(2, result.getFindings().size());
        for (UnifiedFinding finding : result.getFindings()) {
            if ("php-sql-injection-raw-query".equals(finding.getRuleCode())) {
                assertEquals("MEDIUM", finding.getSeverity(), "规则台账级别覆盖引擎默认（大写归一）");
            }
        }
        verify(findingPersistenceService).persistDetailed(any(), any());
    }

    @Test
    void ruleServiceFailureDoesNotBreakScan() throws IOException {
        // 规则服务读取失败：findings 原样放行（不因治理面故障中断扫描）
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any()))
                .thenReturn(PhpFactImportServiceTest.cannedFacts());
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(findingPersistenceService.persistDetailed(any(), any()))
                .thenReturn(persistStats(1, 1, 1));
        when(sastRuleService.getRulesByLanguage(any()))
                .thenThrow(new RuntimeException("db down"));

        AnalysisHandle handle = engine.submit(request(artifact));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals(1, result.getFindings().size());
    }

    private static Map<String, Object> disabledFindingRow() {
        Map<String, Object> finding = new java.util.HashMap<String, Object>();
        finding.put("ruleCode", "php-ssrf");
        finding.put("type", "SSRF");
        finding.put("severity", "high");
        finding.put("verdict", "PROVEN");
        finding.put("confidence", 1.0);
        finding.put("file", "app/Http/Callback.php");
        finding.put("line", 8);
        finding.put("trace", new java.util.ArrayList<Map<String, Object>>());
        return finding;
    }

    private static Map<String, Object> severityOverrideFindingRow() {
        Map<String, Object> finding = PhpFactImportServiceTest.findingRow();
        finding = new java.util.HashMap<String, Object>(finding);
        finding.put("file", "app/Repositories/OtherRepository.php");
        return finding;
    }

    @Test
    void remoteHttpWorkerPreferredOverCli() throws IOException {
        // worker-v2 HTTP 形态：remoteAvailable 优先，CLI analyze 不被触碰
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.remoteAvailable()).thenReturn(true);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyzeRemote(any())).thenReturn(PhpFactImportServiceTest.cannedFacts());
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(findingPersistenceService.persistDetailed(any(), any()))
                .thenReturn(persistStats(1, 1, 1));

        AnalysisHandle handle = engine.submit(request(artifact));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        verify(workerClient).analyzeRemote(any());
        verify(workerClient, never()).analyze(any(Path.class), anyString(), any(), any(), any(), any());
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals(1, result.getFindings().size());
        verify(callGraphPersistenceService).persist(eq(34L), anyString(), any(), any());
    }

    @Test
    void httpFailureFallsBackToCliWithHttpToCliDegradation() throws IOException {
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.remoteAvailable()).thenReturn(true);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyzeRemote(any())).thenThrow(new RuntimeException("http worker down"));
        when(workerClient.analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any()))
                .thenReturn(PhpFactImportServiceTest.cannedFacts());
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(findingPersistenceService.persistDetailed(any(), any()))
                .thenReturn(persistStats(1, 1, 1));

        AnalysisHandle handle = engine.submit(request(artifact));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        verify(workerClient).analyzeRemote(any());
        verify(workerClient).analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any());
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals("http_to_cli", result.getDegradedReason());
        boolean hasHttpToCli = false;
        for (AnalysisWarning warning : result.getWarnings()) {
            if ("PHP_HTTP_TO_CLI".equals(warning.getCode())
                    && warning.getMessage() != null
                    && warning.getMessage().contains("degraded=http_to_cli")) {
                hasHttpToCli = true;
            }
        }
        assertTrue(hasHttpToCli, "HTTP 失败走 CLI 必须带 PHP_HTTP_TO_CLI / degraded=http_to_cli");
        assertEquals(1, result.getFindings().size());
        assertEquals("php-analysis-worker/1", result.getAnalyzerVersion());
    }

    @Test
    void baselineSuppressedFindingsFilteredBeforePersist() throws IOException {
        // M4 误报基线：命中 suppress 指纹的 finding 不落库，结果带 PHP_BASELINE_SUPPRESSED 提示
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any()))
                .thenReturn(PhpFactImportServiceTest.cannedFacts());
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(baselineService.filterFindings(eq(34L), anyList()))
                .thenAnswer(invocation -> new PhpFindingBaselineService.BaselineFilterResult(
                        java.util.Collections.<UnifiedFinding>emptyList(), 1));
        when(findingPersistenceService.persistDetailed(any(), any())).thenReturn(persistStats(0, 0, 0));

        AnalysisHandle handle = engine.submit(request(artifact));

        AnalysisResult result = engine.collect(handle.getAnalysisRunId());
        assertEquals(0, result.getFindings().size(), "被基线抑制的 finding 不得进入落库链路");
        assertEquals(0, result.getLegacyRuleResults().size());
        boolean hasSuppressedWarning = false;
        for (AnalysisWarning warning : result.getWarnings()) {
            if ("PHP_BASELINE_SUPPRESSED".equals(warning.getCode())) {
                hasSuppressedWarning = true;
            }
        }
        assertTrue(hasSuppressedWarning, "基线过滤必须带 PHP_BASELINE_SUPPRESSED 提示");
    }

    // ---------------------------------------------------------------- 辅助

    private AnalysisRequest request(Path artifact) {
        return AnalysisRequest.builder()
                .analysisRunId("php-run-" + System.nanoTime())
                .taskId(99L)
                .projectId(34L)
                .engine("PHP_SAST")
                .language("php")
                .profile("default")
                .artifactPath(artifact.toString())
                .scanExecutionContext(scanContext())
                .build();
    }

    private ScanExecutionContext scanContext() {
        return ScanExecutionContext.builder()
                .projectId(34L)
                .taskId(99L)
                .engine("PHP_SAST")
                .language("php")
                .triggerSource("unit-test")
                .progressReporter(new ScanProgressReporter() {
                    @Override
                    public void update(int progressPercent, ScanStage stage, String detailMessage) {
                    }

                    @Override
                    public void checkCancelled() {
                    }
                })
                .build();
    }

    private PhpProjectDetectionResult detection() {
        return PhpProjectDetectionResult.builder()
                .phpProject(true)
                .framework(PhpFrameworkProfile.LARAVEL)
                .phpFileCount(3)
                .composerPresent(true)
                .matchedSignals(new HashSet<String>(Arrays.asList("composer.json")))
                .build();
    }

    private static Map<String, Object> newGraphStub() {
        Map<String, Object> graph = new java.util.LinkedHashMap<String, Object>();
        graph.put("nodes", new ArrayList<Map<String, Object>>());
        graph.put("edges", new ArrayList<Map<String, Object>>());
        return graph;
    }

    @Test
    void workerPathFillsAnalysisMetricsForTaskPage() throws IOException {
        // §15.1 任务页统计：failedFileCount/stageMetrics（框架/文件数/verdict 置信分档）随 metrics 透出
        Path artifact = tempDir.resolve("src");
        Files.createDirectories(artifact);
        when(workerClient.localAvailable()).thenReturn(true);
        when(phpProjectDetector.detect(any(Path.class))).thenReturn(detection());
        when(workerClient.analyze(any(Path.class), eq("LARAVEL"), any(), any(), any(), any()))
                .thenReturn(PhpFactImportServiceTest.cannedFacts());
        when(callGraphPersistenceService.buildGraph(any(PhpFactsIndex.class))).thenReturn(newGraphStub());
        when(findingPersistenceService.persistDetailed(any(), any()))
                .thenReturn(persistStats(1, 1, 1));

        AnalysisHandle handle = engine.submit(request(artifact));
        AnalysisResult result = engine.collect(handle.getAnalysisRunId());

        assertNotNull(result.getMetrics());
        // cannedFacts：1 条 parseError + 1 条 PROVEN finding
        assertEquals(1, result.getMetrics().getFailedFileCount());
        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals(1, result.getMetrics().getPersistedFindingCount());
        Map<String, Object> stage = result.getMetrics().getStageMetrics();
        assertNotNull(stage);
        assertEquals("LARAVEL", stage.get("framework"));
        assertEquals(2, stage.get("phpFileCount"));
        assertEquals(1, stage.get("parseErrorCount"));
        assertEquals(1, stage.get("verdictProven"));
        assertEquals(0, stage.get("verdictSanitized"));
        assertEquals(1, stage.get("highConfidenceCount"));
        assertEquals(0, stage.get("lowConfidenceCount"));
        assertEquals(0, stage.get("suppressedCount"));
    }

    /** M6.3：persistDetailed 桩产物（attempts/evidenceRows/vulnerabilityRows）。 */
    private static com.codeaudit.code_audit_backend.analysis.php.PhpFindingPersistenceService.PersistStats persistStats(
            int attempts, int evidenceRows, int vulnerabilityRows) {
        com.codeaudit.code_audit_backend.analysis.php.PhpFindingPersistenceService.PersistStats stats =
                new com.codeaudit.code_audit_backend.analysis.php.PhpFindingPersistenceService.PersistStats();
        stats.attempts = attempts;
        stats.evidenceRows = evidenceRows;
        stats.vulnerabilityRows = vulnerabilityRows;
        return stats;
    }
}
