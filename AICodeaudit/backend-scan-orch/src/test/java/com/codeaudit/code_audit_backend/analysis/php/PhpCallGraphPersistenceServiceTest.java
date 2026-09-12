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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * PHP 调用图落库测试（M2：镜像 GoDeep 行为——graphBuildId 隔离 + 失败回滚）。
 */
class PhpCallGraphPersistenceServiceTest {

    private final PhpFactImportService importService = new PhpFactImportService();

    @Test
    void buildsGraphWithLogicalIdNodesAndResolvedEdges() {
        PhpFactsIndex index = importService.importFacts(PhpFactImportServiceTest.cannedFacts());
        Map<String, Object> graph = new PhpCallGraphPersistenceService(mock(MethodCallGraphService.class))
                .buildGraph(index);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> nodes = (List<Map<String, Object>>) graph.get("nodes");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> edges = (List<Map<String, Object>>) graph.get("edges");
        assertEquals(2, nodes.size());
        assertEquals(1, edges.size());
        assertEquals("php", nodes.get(0).get("language"));
        assertEquals("LARAVEL", nodes.get(0).get("framework"));
        assertEquals("static", edges.get(0).get("callType"));
        // 分层铁律：图上不得出现值流字段
        assertTrue(!edges.get(0).containsKey("argumentMap"));
    }

    @Test
    void persistsAccumulatorWithGraphBuildIdAndCleansUp() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        PhpCallGraphPersistenceService service = new PhpCallGraphPersistenceService(methodCallGraphService);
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
        assertEquals(2, accumulator.getNodeCount());
        assertEquals(1, accumulator.getRelationshipCount());
        assertEquals(MethodNeo4jIds.storageId(34L, "php:app/Repositories/UserRepository.php#findRaw"),
                accumulator.getMethodNodesList().get(0).get("id"));
        verify(methodCallGraphService).cleanupProjectGraphBuild(34L, "php-sast:run-1");
    }

    @Test
    void rollsBackOnPersistFailure() {
        MethodCallGraphService methodCallGraphService = mock(MethodCallGraphService.class);
        PhpCallGraphPersistenceService service = new PhpCallGraphPersistenceService(methodCallGraphService);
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
}
