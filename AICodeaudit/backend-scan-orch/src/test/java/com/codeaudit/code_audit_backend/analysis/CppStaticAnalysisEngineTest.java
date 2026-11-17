package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.cpp.CppCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.cpp.CppFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.cpp.CppGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.worker.CppAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.CppWorkerProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * CPP_SAST 引擎 submit 全链路（结构对齐 CsharpStaticAnalysisEngineTest 黄金模板）：
 * capabilities 不虚报 / fail-closed / CLI→落库链 / 候选驱动的深度提升 / 语言守卫。
 */
class CppStaticAnalysisEngineTest {

    @TempDir
    Path tempDir;

    @Test
    void capabilitiesDoNotStaticallyClaimWorkerFeatures() {
        CppAnalysisWorkerClient client = mock(CppAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(false);
        when(client.remoteAvailable()).thenReturn(false);
        CppStaticAnalysisEngine engine = new CppStaticAnalysisEngine(
                client, new CppWorkerProperties(), mock(CppFindingPersistenceService.class),
                mock(CppCallGraphPersistenceService.class),
                mock(CppGraphCandidateService.class), mock(AnalysisRunService.class));
        assertFalse(engine.capabilities().isCallGraph(), "worker 双通道关闭时不得宣称调用图能力");
        assertFalse(engine.capabilities().isFlowSensitive());
        assertTrue(engine.capabilities().getLanguages().contains("cpp"));
        assertEquals("AST_HEURISTIC", engine.capabilities().getAnalysisLevel());
    }

    @Test
    void submitFailsClosedWhenWorkerDisabled() {
        CppAnalysisWorkerClient client = mock(CppAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(false);
        when(client.remoteAvailable()).thenReturn(false);
        CppWorkerProperties properties = new CppWorkerProperties();
        properties.setFallbackToCompat(false);
        AnalysisRunService runs = mock(AnalysisRunService.class);
        CppStaticAnalysisEngine engine = new CppStaticAnalysisEngine(
                client, properties, mock(CppFindingPersistenceService.class),
                mock(CppCallGraphPersistenceService.class),
                mock(CppGraphCandidateService.class), runs);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("1")
                .language("cpp")
                .artifactPath(tempDir.toString())
                .build();

        // fail-closed 语义：顶层抛 IOException（调度层统一捕获口径），cause 保留原始 IllegalStateException
        IOException error = assertThrows(IOException.class, () -> engine.submit(request));
        assertTrue(error.getCause() instanceof IllegalStateException,
                "cause 必须保留 worker 未启用的根因: " + error.getCause());
        // 失败必须进 analysisRunService.fail，禁止静默吞掉
        verify(runs).fail(any(AnalysisRequest.class), eq("CPP_SAST"), any(Exception.class));
    }

    @Test
    void submitPersistsFindingsAndCallGraphWithoutLanguageMismatch() throws Exception {
        Path project = Files.createDirectories(tempDir.resolve("proj"));
        CppAnalysisWorkerClient client = mock(CppAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(true);
        when(client.remoteAvailable()).thenReturn(false);
        Map<String, Object> finding = new HashMap<String, Object>();
        finding.put("ruleCode", "cpp-command-injection");
        finding.put("type", "COMMAND_INJECTION");
        finding.put("severity", "critical");
        finding.put("file", "cmd_inject.c");
        finding.put("line", 11);
        finding.put("verdict", "PROVEN");
        finding.put("confidence", 1.0);
        finding.put("methodName", "cpp:cmd_inject.c#main");
        finding.put("message", "命令注入：system(cmd)");
        finding.put("sourceKind", "CLI_ARG");
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("schemaVersion", "cpp-facts-v1");
        facts.put("findings", Collections.singletonList(finding));
        facts.put("symbols", Collections.emptyList());
        facts.put("calls", Collections.emptyList());
        facts.put("parseErrors", Collections.emptyList());
        when(client.analyze(any(Path.class), any(AnalysisRequest.class))).thenReturn(facts);
        CppFindingPersistenceService persist = mock(CppFindingPersistenceService.class);
        CppCallGraphPersistenceService graphs = mock(CppCallGraphPersistenceService.class);
        Map<String, Object> graph = new HashMap<String, Object>();
        graph.put("nodes", Collections.emptyList());
        graph.put("edges", Collections.emptyList());
        graph.put("language", "cpp");
        when(graphs.buildGraph(any())).thenReturn(graph);
        AnalysisRunService runs = mock(AnalysisRunService.class);
        CppGraphCandidateService candidates = mock(CppGraphCandidateService.class);
        when(candidates.collectCandidateSinkMethods(any())).thenReturn(Collections.<String>emptyList());
        CppStaticAnalysisEngine engine = new CppStaticAnalysisEngine(
                client, new CppWorkerProperties(), persist, graphs, candidates, runs);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-cpp")
                .projectId(9L)
                .language("cpp")
                .artifactPath(project.toString())
                .build();
        engine.submit(request);
        AnalysisResult collected = engine.collect("run-cpp");
        assertEquals("cpp", collected.getCallGraph().get("language"));
        assertEquals("CPP_SAST", collected.getEngine());
        assertEquals(1, collected.getFindings().size());
        assertEquals(FindingVerdict.PROVEN, collected.getFindings().get(0).getProofStatus());
        verify(graphs).persist(eq(9L), eq("run-cpp"), any());
        verify(persist).persist(any(AnalysisRequest.class), any(AnalysisResult.class));
        verify(persist).logChainEvidenceRunSummary("run-cpp");
        verify(client, never()).analyzeRemote(any(AnalysisRequest.class), any(Path.class));
        verify(runs).complete(any(AnalysisResult.class));
    }

    @Test
    void submitRaisesCallDepthWhenGraphCandidatesPresent() throws Exception {
        Path project = Files.createDirectories(tempDir.resolve("proj"));
        CppAnalysisWorkerClient client = mock(CppAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(true);
        when(client.remoteAvailable()).thenReturn(false);
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("schemaVersion", "cpp-facts-v1");
        facts.put("findings", Collections.emptyList());
        when(client.analyze(any(Path.class), any(AnalysisRequest.class))).thenReturn(facts);
        CppGraphCandidateService candidates = mock(CppGraphCandidateService.class);
        when(candidates.collectCandidateSinkMethods(any()))
                .thenReturn(Arrays.asList("cpp:main.c#system"));
        CppStaticAnalysisEngine engine = new CppStaticAnalysisEngine(
                client, new CppWorkerProperties(), mock(CppFindingPersistenceService.class),
                mock(CppCallGraphPersistenceService.class), candidates, mock(AnalysisRunService.class));

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-cpp-deep")
                .projectId(9L)
                .language("cpp")
                .artifactPath(project.toString())
                .build();
        engine.submit(request);
        // 候选非空：candidateSinkMethods 下发 + maxCallDepth 升到 DEEP_CALL_DEPTH（12）
        ArgumentCaptor<AnalysisRequest> captor = ArgumentCaptor.forClass(AnalysisRequest.class);
        verify(client).analyze(any(Path.class), captor.capture());
        assertEquals(Arrays.asList("cpp:main.c#system"), captor.getValue().getCandidateSinkMethods());
        assertEquals(Integer.valueOf(CppGraphCandidateService.DEEP_CALL_DEPTH),
                captor.getValue().getMaxCallDepth());
    }

    @Test
    void submitRejectsNonCppLanguage() {
        CppAnalysisWorkerClient client = mock(CppAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(true);
        CppStaticAnalysisEngine engine = new CppStaticAnalysisEngine(
                client, new CppWorkerProperties(), mock(CppFindingPersistenceService.class),
                mock(CppCallGraphPersistenceService.class), mock(CppGraphCandidateService.class),
                mock(AnalysisRunService.class));
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("1")
                .language("java")
                .artifactPath(tempDir.toString())
                .build();
        assertThrows(IllegalArgumentException.class, () -> engine.submit(request));
    }
}
