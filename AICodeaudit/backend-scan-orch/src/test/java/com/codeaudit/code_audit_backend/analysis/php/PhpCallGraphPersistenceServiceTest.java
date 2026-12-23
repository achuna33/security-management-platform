package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * PHP 调用图落库测试（M2：镜像 GoDeep 行为——graphBuildId 隔离 + 失败回滚）。
 */
class PhpCallGraphPersistenceServiceTest {

    private final PhpFactImportService importService = new PhpFactImportService();

    @Test
    void buildsGraphWithLogicalIdNodesAndResolvedEdges() {
        PhpFactsIndex index = importService.importFacts(PhpFactImportServiceTest.cannedFacts());
        Map<String, Object> graph = new PhpCallGraphPersistenceService(mock(MethodCallGraphService.class), mock(PhpSemanticGraphPersistenceService.class), mock(PhpGraphSnapshotService.class))
                .buildGraph(index);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> nodes = (List<Map<String, Object>>) graph.get("nodes");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> edges = (List<Map<String, Object>>) graph.get("edges");
        // TODO-143：夹具含 1 条未解析调用——2 符号节点 + 1 php:unresolved 合成节点、2 边
        assertEquals(3, nodes.size());
        assertEquals(2, edges.size());
        assertEquals("php", nodes.get(0).get("language"));
        assertEquals("LARAVEL", nodes.get(0).get("framework"));
        assertEquals("static", edges.get(0).get("callType"));
        // M-R2a：单目标主边
        assertEquals(Boolean.TRUE, edges.get(0).get("primary"));
        assertEquals(1, edges.get(0).get("targetsCount"));
        assertTrue(!edges.get(0).containsKey("polymorphic"));
        // 分层铁律：图上不得出现值流字段
        assertTrue(!edges.get(0).containsKey("argumentMap"));
        // 未解析调用以合成节点边保留（LOW 置信），不再静默丢弃
        Map<String, Object> unresolvedEdge = edges.get(1);
        assertTrue(String.valueOf(unresolvedEdge.get("calleeId")).startsWith("php:unresolved:"),
                "未解析调用应指向 php:unresolved 合成节点: " + unresolvedEdge);
        assertEquals("LOW", unresolvedEdge.get("confidence"));
    }

    @Test
    void persistEdgeRowsCarryMr2aAttributesAndDispatchType() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        PhpCallGraphPersistenceService service = new PhpCallGraphPersistenceService(
                methodCallGraphService,
                mock(PhpSemanticGraphPersistenceService.class),
                mock(PhpGraphSnapshotService.class));

        List<String> alts = new java.util.ArrayList<String>();
        alts.add("php:app/I.php#impl1");
        Map<String, Object> call = new java.util.HashMap<String, Object>();
        call.put("callerLogicalId", "php:app/A.php#run");
        call.put("calleeLogicalId", "php:app/I.php#impl0");
        call.put("kind", "instance");
        call.put("line", 9);
        call.put("confidence", "MEDIUM");
        call.put("alternateCallees", alts);
        call.put("polymorphic", true);

        Map<String, Object> symbol = new java.util.HashMap<String, Object>();
        symbol.put("logicalId", "php:app/A.php#run");
        symbol.put("name", "run");
        symbol.put("file", "app/A.php");
        symbol.put("kind", "method");

        PhpFactsIndex index = PhpFactsIndex.builder()
                .framework("LARAVEL")
                .callableSymbols(java.util.Collections.singletonList(symbol))
                .resolvedCalls(java.util.Collections.singletonList(call))
                .build();
        Map<String, Object> graph = service.buildGraph(index);
        service.persist(9L, "run-mr2a", graph);

        ArgumentCaptor<CallGraphProjectAccumulator> accumulatorCaptor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        verify(methodCallGraphService).persistProjectCallGraph(
                eq(9L), accumulatorCaptor.capture(), isNull(), eq("php-sast:run-mr2a"));
        List<Map<String, Object>> rels = accumulatorCaptor.getValue().getRelationshipsList();
        assertEquals(2, rels.size());
        Map<String, Object> primary = rels.get(0);
        assertEquals(Boolean.TRUE, primary.get("primary"));
        assertEquals(2, primary.get("targetsCount"));
        assertEquals("instance", primary.get("callType"));
        assertEquals("instance", primary.get("dispatchType"));
        Map<String, Object> alt = rels.get(1);
        assertEquals(Boolean.FALSE, alt.get("primary"));
        assertEquals(Boolean.TRUE, alt.get("polymorphic"));
        assertEquals(2, alt.get("targetsCount"));
    }

    @Test
    void vendorSymbolsAreFlaggedOnTheGraphAndBusinessNodesAreNot() {
        // Worker 按需解析的 vendor 符号（如 Illuminate\Database\Query\Builder::raw）只进图、不产 finding。
        // 标记必须一路透传到落图行：图查询 / 链上下文的邻域据此把 vendor 与业务代码区分开。
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        PhpCallGraphPersistenceService service = new PhpCallGraphPersistenceService(
                methodCallGraphService, mock(PhpSemanticGraphPersistenceService.class),
                mock(PhpGraphSnapshotService.class));

        Map<String, Object> business = new java.util.HashMap<String, Object>();
        business.put("logicalId", "php:app/Order.php#total");
        business.put("name", "total");
        business.put("file", "app/Order.php");
        business.put("kind", "method");
        Map<String, Object> vendor = new java.util.HashMap<String, Object>();
        vendor.put("logicalId", "php:vendor/illuminate/db/Builder.php#raw");
        vendor.put("name", "raw");
        vendor.put("file", "vendor/illuminate/db/Builder.php");
        vendor.put("kind", "method");
        vendor.put("vendor", true);
        Map<String, Object> call = new java.util.HashMap<String, Object>();
        call.put("callerLogicalId", "php:app/Order.php#total");
        call.put("calleeLogicalId", "php:vendor/illuminate/db/Builder.php#raw");
        call.put("kind", "static");
        call.put("line", 12);

        PhpFactsIndex index = PhpFactsIndex.builder()
                .framework("LARAVEL")
                .callableSymbols(java.util.Arrays.asList(business, vendor))
                .resolvedCalls(java.util.Collections.singletonList(call))
                .build();
        service.persist(11L, "run-vendor", service.buildGraph(index));

        ArgumentCaptor<CallGraphProjectAccumulator> accumulatorCaptor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        verify(methodCallGraphService).persistProjectCallGraph(
                eq(11L), accumulatorCaptor.capture(), isNull(), eq("php-sast:run-vendor"));
        List<Map<String, Object>> nodes = accumulatorCaptor.getValue().getMethodNodesList();
        Map<String, Object> vendorRow = null;
        Map<String, Object> businessRow = null;
        for (Map<String, Object> node : nodes) {
            if (String.valueOf(node.get("logicalId")).contains("vendor/illuminate")) {
                vendorRow = node;
            } else if ("php:app/Order.php#total".equals(node.get("logicalId"))) {
                businessRow = node;
            }
        }
        assertTrue(vendorRow != null, "vendor 符号节点应落图");
        assertEquals(Boolean.TRUE, vendorRow.get("vendor"));
        assertTrue(businessRow != null, "业务节点应落图");
        assertTrue(!businessRow.containsKey("vendor"), "业务节点不得被打上 vendor 标记");
    }

    @Test
    void persistsAccumulatorWithGraphBuildIdAndCleansUp() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        PhpCallGraphPersistenceService service = new PhpCallGraphPersistenceService(methodCallGraphService, mock(PhpSemanticGraphPersistenceService.class), mock(PhpGraphSnapshotService.class));
        PhpFactsIndex index = importService.importFacts(PhpFactImportServiceTest.cannedFacts());
        Map<String, Object> graph = service.buildGraph(index);

        service.persist(34L, "run-1", graph);

        ArgumentCaptor<CallGraphProjectAccumulator> accumulatorCaptor =
                ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        ArgumentCaptor<String> buildIdCaptor = ArgumentCaptor.forClass(String.class);
        verify(methodCallGraphService).persistProjectCallGraph(
                eq(34L), accumulatorCaptor.capture(), isNull(), buildIdCaptor.capture());
        assertEquals("php-sast:run-1", buildIdCaptor.getValue());
        CallGraphProjectAccumulator accumulator = accumulatorCaptor.getValue();
        // TODO-143：+1 未解析合成节点与边（php:unresolved）
        assertEquals(3, accumulator.getNodeCount());
        assertEquals(2, accumulator.getRelationshipCount());
        assertEquals(MethodNeo4jIds.storageId(34L, "php:app/Repositories/UserRepository.php#findRaw"),
                accumulator.getMethodNodesList().get(0).get("id"));
        verify(methodCallGraphService).cleanupProjectGraphBuild(34L, "php-sast:run-1");
    }

    @Test
    void rollsBackOnPersistFailure() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        PhpCallGraphPersistenceService service = new PhpCallGraphPersistenceService(methodCallGraphService, mock(PhpSemanticGraphPersistenceService.class), mock(PhpGraphSnapshotService.class));
        PhpFactsIndex index = importService.importFacts(PhpFactImportServiceTest.cannedFacts());
        Map<String, Object> graph = service.buildGraph(index);
        doThrow(new RuntimeException("neo4j down"))
                .when(methodCallGraphService)
                .persistProjectCallGraph(any(Long.class), any(CallGraphProjectAccumulator.class),
                        any(), any(String.class));

        RuntimeException failure = assertThrows(RuntimeException.class,
                () -> service.persist(34L, "run-2", graph));
        assertEquals("neo4j down", failure.getMessage());
        verify(methodCallGraphService).rollbackProjectGraphBuild(34L, "php-sast:run-2");
    }

    @Test
    void incrementalReplaceDeletesEdgesBeforeMethodsAndSupportsEmptyAccumulator() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        PhpCallGraphPersistenceService service = new PhpCallGraphPersistenceService(
                methodCallGraphService,
                mock(PhpSemanticGraphPersistenceService.class),
                mock(PhpGraphSnapshotService.class));

        Map<String, Object> facts = new java.util.LinkedHashMap<String, Object>();
        facts.put("affectedFiles", java.util.Collections.singletonList("app/Http/Controllers/UserController.php"));
        facts.put("symbols", java.util.Collections.emptyList());
        facts.put("routes", java.util.Collections.emptyList());

        service.persistIncremental(34L, "run-empty", java.util.Collections.emptyMap(), facts);

        org.mockito.InOrder order = inOrder(methodCallGraphService);
        order.verify(methodCallGraphService).replaceProjectCallGraphFiles(
                eq(34L),
                eq(java.util.Collections.singletonList("app/Http/Controllers/UserController.php")),
                any(CallGraphProjectAccumulator.class),
                eq("php-sast:run-empty"));
        verifyNoMoreInteractions(methodCallGraphService);
    }
}
