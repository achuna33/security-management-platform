package com.codeaudit.code_audit_backend.analysis;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class GoDeepFindingPersistenceServiceTest {

    @Test
    void projectsFindingEvidenceIntoAiCompatibleGoCallPathWithoutDroppingWorkerGraph() throws Exception {
        FindingEvidencePersistenceService evidenceService = mock(FindingEvidencePersistenceService.class);
        when(evidenceService.persist(any(String.class), any(UnifiedFinding.class), any(String.class), eq(true)))
                .thenReturn(101L);
        ObjectMapper objectMapper = new ObjectMapper();
        GoDeepFindingPersistenceService service = new GoDeepFindingPersistenceService(
                evidenceService, objectMapper);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("go-run-1")
                .projectId(7L)
                .taskId(42L)
                .build();
        AnalysisResult result = AnalysisResult.builder()
                .analyzerVersion("go-deep-ast/0.1.0")
                .modelPackVersion("go-rules-test")
                .callGraph(workerGraph())
                .findings(Collections.singletonList(UnifiedFinding.builder()
                        .ruleCode("go-sql-injection")
                        .file("handler.go")
                        .line(12)
                        .methodName("runQuery")
                        .proofStatus(FindingVerdict.PROVEN)
                        .evidence(Arrays.asList(
                                EvidenceStep.builder().sequence(1).role("SOURCE")
                                        .logicalId("go:example.com/audit#Handlerfunc(input string)")
                                        .file("handler.go").line(3).methodName("Handler").build(),
                                EvidenceStep.builder().sequence(2).role("SINK")
                                        .logicalId("go:example.com/audit#runQueryfunc(query string)")
                                        .file("handler.go").line(12).methodName("runQuery").build()))
                        .build()))
                .build();

        assertEquals(1, service.persist(request, result));

        ArgumentCaptor<String> graphJson = ArgumentCaptor.forClass(String.class);
        verify(evidenceService).persist(eq("go-run-1"), any(UnifiedFinding.class), graphJson.capture(), eq(true));
        JsonNode graph = objectMapper.readTree(graphJson.getValue());
        assertEquals("go-call-graph/v1", graph.path("schemaVersion").asText());
        assertEquals("go", graph.path("language").asText());
        assertEquals("go0->go1", graph.path("relationship").asText());
        assertEquals("go:example.com/audit#Handlerfunc(input string)",
                graph.path("go0").path("properties").path("logicalId").asText());
        assertEquals("handler.go", graph.path("go1").path("properties").path("file").asText());
        assertTrue(graph.path("workerGraph").path("nodes").isArray());
    }

    @Test
    void negativeVerdictsPersistEvidenceOnlyByDefault() {
        FindingEvidencePersistenceService evidenceService = mock(FindingEvidencePersistenceService.class);
        GoDeepFindingPersistenceService service = new GoDeepFindingPersistenceService(
                evidenceService, new ObjectMapper());

        AnalysisResult result = AnalysisResult.builder()
                .findings(Arrays.asList(
                        finding("go-path-traversal", "PATH_TRAVERSAL", FindingVerdict.SANITIZED),
                        finding("go-path-traversal", "PATH_TRAVERSAL", FindingVerdict.NOT_REACHABLE)))
                .build();

        assertEquals(2, service.persist(request(), result));
        // 否定判定（SANITIZED/NOT_REACHABLE）只落证据不落漏洞行
        verify(evidenceService, org.mockito.Mockito.times(2))
                .persist(any(String.class), any(UnifiedFinding.class), any(), eq(false));
    }

    @Test
    void sqlInjectionPrecisionGateKeepsNonProvenEvidenceOnly() {
        FindingEvidencePersistenceService evidenceService = mock(FindingEvidencePersistenceService.class);
        GoDeepFindingPersistenceService service = new GoDeepFindingPersistenceService(
                evidenceService, new ObjectMapper());

        AnalysisResult result = AnalysisResult.builder()
                .findings(Arrays.asList(
                        finding("go-sql-injection", "SQL_INJECTION", FindingVerdict.CANDIDATE),
                        finding("go-sql-injection", "SQL_INJECTION", FindingVerdict.PROVEN),
                        finding("go-weak-random", "WEAK_RANDOMNESS", FindingVerdict.CANDIDATE)))
                .build();

        assertEquals(3, service.persist(request(), result));
        ArgumentCaptor<Boolean> persistFlag = ArgumentCaptor.forClass(Boolean.class);
        verify(evidenceService, org.mockito.Mockito.times(3))
                .persist(any(String.class), any(UnifiedFinding.class), any(), persistFlag.capture());
        // 非 PROVEN 的 SQL 注入只落证据；PROVEN 与非 SQL 规则照常落漏洞行
        assertEquals(Arrays.asList(false, true, true), persistFlag.getAllValues());
    }

    @Test
    void inconclusiveVerdictsPersistEvidenceOnlyByDefault() {
        FindingEvidencePersistenceService evidenceService = mock(FindingEvidencePersistenceService.class);
        GoDeepFindingPersistenceService service = new GoDeepFindingPersistenceService(
                evidenceService, new ObjectMapper());

        AnalysisResult result = AnalysisResult.builder()
                .findings(Arrays.asList(
                        finding("go-xss", "XSS", FindingVerdict.INCONCLUSIVE),
                        finding("go-xss", "XSS", FindingVerdict.CANDIDATE)))
                .build();

        assertEquals(2, service.persist(request(), result));
        // INCONCLUSIVE 是引擎局限导致的无法判定（对齐 worker newNegativeTaintFinding
        // 注释"否定/INCONCLUSIVE 只落证据不落漏洞行"），不得落成漏洞行；CANDIDATE 照常落库
        ArgumentCaptor<Boolean> persistFlag = ArgumentCaptor.forClass(Boolean.class);
        verify(evidenceService, org.mockito.Mockito.times(2))
                .persist(any(String.class), any(UnifiedFinding.class), any(), persistFlag.capture());
        assertEquals(Arrays.asList(false, true), persistFlag.getAllValues());
    }

    @Test
    void negativeVerdictsAreSkippedWhenEvidenceOnlyGateDisabled() {
        FindingEvidencePersistenceService evidenceService = mock(FindingEvidencePersistenceService.class);
        GoDeepFindingPersistenceService service = new GoDeepFindingPersistenceService(
                evidenceService, new ObjectMapper());
        org.springframework.test.util.ReflectionTestUtils.setField(service, "evidenceOnlyVerdicts", false);

        AnalysisResult result = AnalysisResult.builder()
                .findings(Arrays.asList(
                        finding("go-path-traversal", "PATH_TRAVERSAL", FindingVerdict.NOT_REACHABLE),
                        finding("go-weak-random", "WEAK_RANDOMNESS", FindingVerdict.CANDIDATE)))
                .build();

        // 回退为 v1 现状行为：否定 finding 不持久化，其余正常落漏洞行
        assertEquals(1, service.persist(request(), result));
        verify(evidenceService, org.mockito.Mockito.times(1))
                .persist(any(String.class), any(UnifiedFinding.class), any(), eq(true));
    }

    private AnalysisRequest request() {
        return AnalysisRequest.builder()
                .analysisRunId("go-run-gate")
                .projectId(7L)
                .taskId(42L)
                .build();
    }

    private UnifiedFinding finding(String ruleCode, String type, FindingVerdict verdict) {
        return UnifiedFinding.builder()
                .ruleCode(ruleCode)
                .type(type)
                .file("handler.go")
                .line(12)
                .methodName("Handler")
                .proofStatus(verdict)
                .confidenceScore(0.4)
                .build();
    }

    private Map<String, Object> workerGraph() {
        Map<String, Object> handler = node("go:example.com/audit#Handlerfunc(input string)",
                "Handler", 3);
        Map<String, Object> query = node("go:example.com/audit#runQueryfunc(query string)",
                "runQuery", 12);
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Arrays.<Object>asList(handler, query));
        graph.put("edges", Collections.emptyList());
        return graph;
    }

    private Map<String, Object> node(String logicalId, String name, int startLine) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("logicalId", logicalId);
        result.put("name", name);
        result.put("className", "example.com/audit");
        result.put("signature", "func " + name + "(string)");
        result.put("file", "handler.go");
        result.put("startLine", startLine);
        result.put("endLine", startLine + 2);
        result.put("language", "go");
        return result;
    }
}
