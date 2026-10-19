package com.codeaudit.code_audit_backend.analysis.csharp;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class CsharpCallGraphPersistenceServiceTest {

    @Test
    void persistMapsMethodSymbolsAndLogicalCallEdges() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        CsharpCallGraphPersistenceService service = new CsharpCallGraphPersistenceService(methodCallGraphService);

        Map<String, Object> type = new HashMap<String, Object>();
        type.put("kind", "class");
        type.put("logicalId", "csharp:Home.cs#HomeController");
        type.put("name", "HomeController");
        type.put("file", "Home.cs");

        Map<String, Object> method = new HashMap<String, Object>();
        method.put("kind", "method");
        method.put("logicalId", "csharp:Home.cs#HomeController.Index");
        method.put("name", "Index");
        method.put("className", "HomeController");
        method.put("file", "Home.cs");
        method.put("startLine", Integer.valueOf(10));

        Map<String, Object> ilMethod = new HashMap<String, Object>();
        ilMethod.put("kind", "il-method");
        ilMethod.put("logicalId", "csharp-il:App::HomeController::Index");
        ilMethod.put("name", "Index");
        ilMethod.put("file", "bin/App.dll");

        Map<String, Object> resolved = new HashMap<String, Object>();
        resolved.put("from", "Index");
        resolved.put("to", "Query");
        resolved.put("kind", "instance");
        resolved.put("file", "Home.cs");
        resolved.put("line", Integer.valueOf(12));
        resolved.put("callerLogicalId", "csharp:Home.cs#HomeController.Index");
        resolved.put("calleeLogicalId", "csharp:Db.cs#Db.Query");

        Map<String, Object> unresolved = new HashMap<String, Object>();
        unresolved.put("from", "Index");
        unresolved.put("to", "ToString");
        unresolved.put("kind", "instance");
        unresolved.put("callerLogicalId", "csharp:Home.cs#HomeController.Index");
        unresolved.put("calleeLogicalId", null);

        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("symbols", Arrays.asList(type, method, ilMethod));
        facts.put("calls", Arrays.asList(resolved, unresolved));

        Map<String, Object> graph = service.buildGraph(facts);
        service.persist(17L, "42:CSHARP_SAST:main", graph);

        ArgumentCaptor<CallGraphProjectAccumulator> accumulatorCaptor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        verify(methodCallGraphService).persistProjectCallGraph(
                eq(17L), accumulatorCaptor.capture(), isNull(), eq("csharp-sast:42:CSHARP_SAST:main"));
        CallGraphProjectAccumulator accumulator = accumulatorCaptor.getValue();
        // TODO-143：夹具的 unresolved 边（calleeLogicalId=null 且无同名方法可回填）不再丢弃——
        // 保留为 csharp:unresolved 合成节点边（2 符号节点 + 1 合成 = 3）
        assertEquals(3, accumulator.getNodeCount());
        assertEquals(2, accumulator.getRelationshipCount());
        boolean hasUnresolvedNode = false;
        for (Map<String, Object> node : accumulator.getMethodNodesList()) {
            if (Boolean.TRUE.equals(node.get("synthetic"))
                    && String.valueOf(node.get("logicalId")).startsWith("csharp:unresolved:")) {
                hasUnresolvedNode = true;
            }
        }
        assertTrue(hasUnresolvedNode, "未解析调用应产 csharp:unresolved 合成节点");
        assertEquals("csharp", accumulator.getMethodNodesList().get(0).get("language"));
        assertEquals(MethodNeo4jIds.storageId(17L, "csharp:Home.cs#HomeController.Index"),
                accumulator.getRelationshipsList().get(0).get("callerId"));
        assertEquals(MethodNeo4jIds.storageId(17L, "csharp:Db.cs#Db.Query"),
                accumulator.getRelationshipsList().get(0).get("calleeId"));
        assertEquals(Collections.singletonList(CsharpCallGraphPersistenceService.GRAPH_SOURCE),
                accumulator.getRelationshipsList().get(0).get("sources"));
        verify(methodCallGraphService).cleanupProjectGraphBuild(17L, "csharp-sast:42:CSHARP_SAST:main");
    }

    @Test
    void persistSkipsWhenNoMethodNodesOrLogicalEdges() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        CsharpCallGraphPersistenceService service = new CsharpCallGraphPersistenceService(methodCallGraphService);
        Map<String, Object> call = new HashMap<String, Object>();
        call.put("from", "Index");
        call.put("to", "Query");
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("symbols", Collections.emptyList());
        facts.put("calls", Collections.singletonList(call));
        service.persist(1L, "run", service.buildGraph(facts));
        verify(methodCallGraphService, never()).persistProjectCallGraph(
                eq(1L), org.mockito.ArgumentMatchers.any(CallGraphProjectAccumulator.class),
                isNull(), org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void persistResolvesUniqueCalleeNameAgainstMethodSymbols() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        CsharpCallGraphPersistenceService service = new CsharpCallGraphPersistenceService(methodCallGraphService);
        Map<String, Object> caller = new HashMap<String, Object>();
        caller.put("kind", "method");
        caller.put("logicalId", "csharp:Home.cs#HomeController.Index");
        caller.put("name", "Index");
        caller.put("file", "Home.cs");
        Map<String, Object> callee = new HashMap<String, Object>();
        callee.put("kind", "method");
        callee.put("logicalId", "csharp:Db.cs#Db.Query");
        callee.put("name", "Query");
        callee.put("file", "Db.cs");
        Map<String, Object> call = new HashMap<String, Object>();
        call.put("from", "Index");
        call.put("to", "Query");
        call.put("kind", "instance");
        call.put("callerLogicalId", "csharp:Home.cs#HomeController.Index");
        call.put("calleeLogicalId", null);
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("symbols", Arrays.asList(caller, callee));
        facts.put("calls", Collections.singletonList(call));
        service.persist(3L, "run", service.buildGraph(facts));
        ArgumentCaptor<CallGraphProjectAccumulator> captor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        verify(methodCallGraphService).persistProjectCallGraph(
                eq(3L), captor.capture(), isNull(), eq("csharp-sast:run"));
        assertEquals(1, captor.getValue().getRelationshipCount());
        assertEquals(MethodNeo4jIds.storageId(3L, "csharp:Db.cs#Db.Query"),
                captor.getValue().getRelationshipsList().get(0).get("calleeId"));
    }

    @Test
    void persistIncrementalReplacesAffectedFiles() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        CsharpCallGraphPersistenceService service = new CsharpCallGraphPersistenceService(methodCallGraphService);
        Map<String, Object> method = new HashMap<String, Object>();
        method.put("kind", "method");
        method.put("logicalId", "csharp:Home.cs#Home.Index");
        method.put("name", "Index");
        method.put("file", "Home.cs");
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("symbols", Collections.singletonList(method));
        facts.put("calls", Collections.emptyList());
        facts.put("affectedFiles", Collections.singletonList("Home.cs"));
        Map<String, Object> graph = service.buildGraph(facts);
        service.persistIncremental(9L, "inc-1", graph, facts);
        verify(methodCallGraphService).replaceProjectCallGraphFiles(
                eq(9L), eq(Collections.singletonList("Home.cs")),
                org.mockito.ArgumentMatchers.any(CallGraphProjectAccumulator.class),
                eq("csharp-sast:inc-1"));
        verify(methodCallGraphService, never()).persistProjectCallGraph(
                eq(9L), org.mockito.ArgumentMatchers.any(CallGraphProjectAccumulator.class),
                isNull(), org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void unresolvedCalleeKeptAsSyntheticNodeEdgeWithLowConfidence() {
        // TODO-143（对齐 Go <unresolved>/PHP php:unresolved）：callee 无法解析（扩展方法/LINQ
        // metadata-only、委托目标无源码）不再静默丢边——保留为 csharp:unresolved 合成节点边
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        CsharpCallGraphPersistenceService service = new CsharpCallGraphPersistenceService(methodCallGraphService);

        Map<String, Object> method = new HashMap<String, Object>();
        method.put("kind", "method");
        method.put("logicalId", "csharp:Svc.cs#QueryService.Run");
        method.put("name", "Run");
        method.put("className", "QueryService");
        method.put("file", "Svc.cs");

        Map<String, Object> unresolved = new HashMap<String, Object>();
        unresolved.put("callerLogicalId", "csharp:Svc.cs#QueryService.Run");
        unresolved.put("to", "Select"); // 无同名方法可回填（LINQ 扩展方法 metadata-only 场景）
        unresolved.put("kind", "extension");
        unresolved.put("line", Integer.valueOf(40));

        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("symbols", Collections.singletonList(method));
        facts.put("calls", Collections.singletonList(unresolved));

        service.persist(61L, "run-u1", service.buildGraph(facts));

        ArgumentCaptor<CallGraphProjectAccumulator> captor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        verify(methodCallGraphService).persistProjectCallGraph(
                eq(61L), captor.capture(), isNull(), org.mockito.ArgumentMatchers.anyString());
        CallGraphProjectAccumulator accumulator = captor.getValue();
        assertEquals(2, accumulator.getNodeCount(), "真实方法 + 未解析合成节点");
        assertEquals(1, accumulator.getRelationshipCount());
        boolean hasSynthetic = false;
        for (Map<String, Object> node : accumulator.getMethodNodesList()) {
            if (Boolean.TRUE.equals(node.get("synthetic"))
                    && String.valueOf(node.get("logicalId")).startsWith("csharp:unresolved:")) {
                hasSynthetic = true;
            }
        }
        assertTrue(hasSynthetic, "应存在 csharp:unresolved 合成节点");
    }
}
