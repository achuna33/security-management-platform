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
