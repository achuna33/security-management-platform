package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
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
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class GoDeepCallGraphPersistenceServiceTest {

    @Test
    void convertsWorkerGraphIntoProjectScopedNeo4jNodesAndCallsEdges() {
        MethodCallGraphService graphService = mock(MethodCallGraphService.class);
        GoDeepCallGraphPersistenceService service = new GoDeepCallGraphPersistenceService(graphService);

        service.persist(7L, "42:GO_DEEP:main", workerGraph());

        ArgumentCaptor<CallGraphProjectAccumulator> accumulatorCaptor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        ArgumentCaptor<String> graphBuildCaptor = ArgumentCaptor.forClass(String.class);
        verify(graphService).persistProjectCallGraph(
                eq(7L), accumulatorCaptor.capture(), eq(null), graphBuildCaptor.capture());
        verify(graphService).cleanupProjectGraphBuild(7L, "go-deep:42:GO_DEEP:main");

        CallGraphProjectAccumulator accumulator = accumulatorCaptor.getValue();
        assertEquals("go-deep:42:GO_DEEP:main", graphBuildCaptor.getValue());
        assertEquals(2, accumulator.getNodeCount());
        assertEquals(1, accumulator.getRelationshipCount());

        List<Map<String, Object>> nodes = accumulator.getMethodNodesList();
        assertTrue(nodes.stream().anyMatch(node ->
                MethodNeo4jIds.storageId(7L, "go:example.com/audit#Handlerfunc(*http.Request)")
                        .equals(node.get("id"))
                        && "go".equals(node.get("language"))
                        && "handler.go".equals(node.get("file"))
                        && Integer.valueOf(12).equals(node.get("startLine"))));

        Map<String, Object> edge = accumulator.getRelationshipsList().get(0);
        assertEquals(MethodNeo4jIds.storageId(7L, "go:example.com/audit#Handlerfunc(*http.Request)"),
                edge.get("callerId"));
        assertEquals(MethodNeo4jIds.storageId(7L, "go:example.com/audit#runQueryfunc(string)"),
                edge.get("calleeId"));
        assertEquals(Collections.singletonList("GO_WORKER"), edge.get("sources"));
        assertEquals(Integer.valueOf(16), edge.get("line"));
        assertEquals("runQuery(db, query)", edge.get("callExpr"));
    }

    @Test
    void rollsBackPendingBuildWhenNeo4jWriteFails() {
        MethodCallGraphService graphService = mock(MethodCallGraphService.class);
        doThrow(new IllegalStateException("neo4j unavailable")).when(graphService)
                .persistProjectCallGraph(eq(7L), any(CallGraphProjectAccumulator.class),
                        eq(null), eq("go-deep:go-run"));
        GoDeepCallGraphPersistenceService service = new GoDeepCallGraphPersistenceService(graphService);

        try {
            service.persist(7L, "go-run", workerGraph());
        } catch (IllegalStateException expected) {
            assertEquals("neo4j unavailable", expected.getMessage());
        }

        verify(graphService).rollbackProjectGraphBuild(7L, "go-deep:go-run");
        verify(graphService, never()).cleanupProjectGraphBuild(7L, "go-deep:go-run");
    }

    private Map<String, Object> workerGraph() {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Arrays.<Object>asList(
                node("go:example.com/audit#Handlerfunc(*http.Request)", "Handler", 12),
                node("go:example.com/audit#runQueryfunc(string)", "runQuery", 20)));
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("callerId", "go:example.com/audit#Handlerfunc(*http.Request)");
        edge.put("calleeId", "go:example.com/audit#runQueryfunc(string)");
        edge.put("line", 16);
        edge.put("callExpr", "runQuery(db, query)");
        edge.put("dispatchType", "direct");
        edge.put("confidence", "HIGH");
        graph.put("edges", Collections.<Object>singletonList(edge));
        return graph;
    }

    private Map<String, Object> node(String logicalId, String name, int startLine) {
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", logicalId);
        node.put("name", name);
        node.put("signature", "func " + name + "(string)");
        node.put("file", "handler.go");
        node.put("startLine", startLine);
        node.put("endLine", startLine + 3);
        node.put("packageName", "example.com/audit");
        node.put("modulePath", "example.com/audit");
        node.put("language", "go");
        return node;
    }
}
