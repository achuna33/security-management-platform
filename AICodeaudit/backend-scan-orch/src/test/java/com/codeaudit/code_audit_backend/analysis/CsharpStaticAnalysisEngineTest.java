package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.csharp.CsharpCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpGraphCandidateService;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpWorkerProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CsharpStaticAnalysisEngineTest {

    @TempDir
    Path tempDir;

    @Test
    void capabilitiesDoNotStaticallyClaimFrameworkModels() {
        CsharpAnalysisWorkerClient client = mock(CsharpAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(false);
        when(client.remoteAvailable()).thenReturn(false);
        CsharpStaticAnalysisEngine engine = new CsharpStaticAnalysisEngine(
                client, new CsharpWorkerProperties(), mock(CsharpFindingPersistenceService.class),
                mock(CsharpCallGraphPersistenceService.class),
                mock(CsharpGraphCandidateService.class), mock(AnalysisRunService.class));
        assertFalse(engine.capabilities().isFrameworkModels(),
                "C# 不得在无版本化框架模型包健康检查时静态宣称 frameworkModels=true");
        assertEquals("TYPE_AWARE", engine.capabilities().getAnalysisLevel());
    }

    @Test
    void submitFailsClosedWhenWorkerDisabled() {
        CsharpAnalysisWorkerClient client = mock(CsharpAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(false);
        when(client.remoteAvailable()).thenReturn(false);
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        properties.setFallbackToCompat(false);
        CsharpFindingPersistenceService persist = mock(CsharpFindingPersistenceService.class);
        AnalysisRunService runs = mock(AnalysisRunService.class);
        CsharpStaticAnalysisEngine engine = new CsharpStaticAnalysisEngine(
                client, properties, persist, mock(CsharpCallGraphPersistenceService.class),
                mock(CsharpGraphCandidateService.class), runs);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("1")
                .language("csharp")
                .artifactPath(tempDir.toString())
                .build();

        assertThrows(IllegalStateException.class, () -> engine.submit(request));
    }

    @Test
    void submitPersistsFindingsAndCallGraphWithoutLanguageMismatch() throws Exception {
        Path project = Files.createDirectories(tempDir.resolve("proj"));
        CsharpAnalysisWorkerClient client = mock(CsharpAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(true);
        when(client.remoteAvailable()).thenReturn(false);
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("schemaVersion", "csharp-facts-v1");
        facts.put("findings", Collections.emptyList());
        when(client.analyze(any(Path.class), any(AnalysisRequest.class))).thenReturn(facts);
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        CsharpFindingPersistenceService persist = mock(CsharpFindingPersistenceService.class);
        CsharpCallGraphPersistenceService graphs = mock(CsharpCallGraphPersistenceService.class);
        Map<String, Object> graph = new HashMap<String, Object>();
        graph.put("nodes", Collections.emptyList());
        graph.put("edges", Collections.emptyList());
        graph.put("language", "csharp");
        when(graphs.buildGraph(any())).thenReturn(graph);
        AnalysisRunService runs = mock(AnalysisRunService.class);
        CsharpGraphCandidateService candidates = mock(CsharpGraphCandidateService.class);
        when(candidates.collectCandidateSinkMethods(any())).thenReturn(Collections.<String>emptyList());
        CsharpStaticAnalysisEngine engine = new CsharpStaticAnalysisEngine(
                client, properties, persist, graphs, candidates, runs);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-cs")
                .projectId(9L)
                .language("csharp")
                .artifactPath(project.toString())
                .build();
        engine.submit(request);
        AnalysisResult collected = engine.collect("run-cs");
        assertEquals("csharp", collected.getCallGraph().get("language"));
        verify(graphs).persist(eq(9L), eq("run-cs"), any());
        verify(persist).persist(any(AnalysisRequest.class), any(AnalysisResult.class));
        verify(client, never()).analyzeRemote(any(AnalysisRequest.class), any(Path.class));
    }

    @Test
    void submitCarriesStrictNativeBusinessFactsThroughTheActualEngine() throws Exception {
        com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        Path fixture = java.nio.file.Paths.get(System.getProperty("contract.dir", "../contracts/worker-v1/fixtures"), "analysis-result.csharp-authorization.json");
        Map<String, Object> envelope = mapper.readValue(Files.readAllBytes(fixture), Map.class);
        Map<String, Object> facts = new HashMap<String, Object>(); facts.put("schemaVersion", "csharp-facts-v1");
        facts.put("businessRelationFacts", envelope.get("businessRelationFacts")); facts.put("symbols", Collections.emptyList()); facts.put("calls", Collections.emptyList());
        CsharpAnalysisWorkerClient client = mock(CsharpAnalysisWorkerClient.class); when(client.localAvailable()).thenReturn(true);
        when(client.analyze(any(Path.class), any(AnalysisRequest.class))).thenReturn(facts);
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        CsharpFindingPersistenceService persist = mock(CsharpFindingPersistenceService.class);
        CsharpGraphCandidateService candidates = mock(CsharpGraphCandidateService.class); when(candidates.collectCandidateSinkMethods(any())).thenReturn(Collections.emptyList());
        CsharpStaticAnalysisEngine engine = new CsharpStaticAnalysisEngine(client, properties, persist,
                new CsharpCallGraphPersistenceService(null), candidates, mock(AnalysisRunService.class));
        engine.submit(AnalysisRequest.builder().analysisRunId("authz-engine").language("csharp").artifactPath(tempDir.toString()).build());
        assertEquals(mapper.valueToTree(envelope.get("businessRelationFacts")), mapper.valueToTree(engine.collect("authz-engine").getBusinessRelationFacts()));
    }

    @Test
    void submitRejectsNonCsharpLanguage() {
        CsharpAnalysisWorkerClient client = mock(CsharpAnalysisWorkerClient.class);
        when(client.localAvailable()).thenReturn(true);
        CsharpStaticAnalysisEngine engine = new CsharpStaticAnalysisEngine(
                client, new CsharpWorkerProperties(), mock(CsharpFindingPersistenceService.class),
                mock(CsharpCallGraphPersistenceService.class), mock(CsharpGraphCandidateService.class),
                mock(AnalysisRunService.class));
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("1")
                .language("java")
                .artifactPath(tempDir.toString())
                .build();
        assertThrows(IllegalArgumentException.class, () -> engine.submit(request));
    }
}
