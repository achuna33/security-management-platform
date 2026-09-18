package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class NodeCallGraphPersistenceServiceTest {

    @Test
    void persistPassesJsLogicalIdsToMethodCallGraphService() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        NodeCallGraphPersistenceService service = new NodeCallGraphPersistenceService(methodCallGraphService);

        Map<String, Object> symbol = new HashMap<String, Object>();
        symbol.put("logicalId", "js:app.js#file-scope#4");
        symbol.put("name", "file-scope");
        symbol.put("file", "app.js");
        symbol.put("startLine", 4);

        Map<String, Object> call = new HashMap<String, Object>();
        call.put("callerLogicalId", "js:app.js#file-scope#4");
        call.put("calleeLogicalId", "js:app.js#run");
        call.put("kind", "call");
        call.put("line", 8);

        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("symbols", java.util.Collections.singletonList(symbol));
        facts.put("calls", java.util.Collections.singletonList(call));

        Map<String, Object> graph = service.buildGraph(facts);
        service.persist(17L, "task-9:NODE_SAST:latest", graph);

        ArgumentCaptor<CallGraphProjectAccumulator> accumulatorCaptor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        verify(methodCallGraphService).persistProjectCallGraph(
                eq(17L), accumulatorCaptor.capture(), isNull(), eq("node-sast:task-9:NODE_SAST:latest"));
        CallGraphProjectAccumulator accumulator = accumulatorCaptor.getValue();
        assertEquals(1, accumulator.getNodeCount());
        assertEquals(1, accumulator.getRelationshipCount());
        assertEquals("js:app.js#file-scope#4", accumulator.getMethodNodesList().get(0).get("logicalId"));
        assertEquals(MethodNeo4jIds.storageId(17L, "js:app.js#file-scope#4"),
                accumulator.getMethodNodesList().get(0).get("id"));
        assertEquals("javascript", accumulator.getMethodNodesList().get(0).get("language"));
        assertEquals(MethodNeo4jIds.storageId(17L, "js:app.js#file-scope#4"),
                accumulator.getRelationshipsList().get(0).get("callerId"));
        assertEquals(MethodNeo4jIds.storageId(17L, "js:app.js#run"),
                accumulator.getRelationshipsList().get(0).get("calleeId"));
        assertTrue(String.valueOf(accumulator.getMethodNodesList().get(0).get("logicalId")).startsWith("js:"));
        verify(methodCallGraphService).cleanupProjectGraphBuild(17L, "node-sast:task-9:NODE_SAST:latest");
    }
}
