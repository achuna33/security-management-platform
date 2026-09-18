package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

class MethodCallGraphServiceTest {

    @Test
    void incrementalReplaceDeletesEdgesBeforeMethodsThenWritesNodesAndEdges() {
        MethodRepository methodRepository = mock(MethodRepository.class);
        MethodCallGraphWriteService writeService = mock(MethodCallGraphWriteService.class);
        MethodCallGraphService service = new MethodCallGraphService(methodRepository, writeService);

        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", "42\u001fphp:app/Controller.php#handle");
        node.put("file", "app/Controller.php");
        node.put("className", "App\\Controller");

        Map<String, Object> relationship = new HashMap<String, Object>();
        relationship.put("callerId", "42\u001fphp:app/Controller.php#handle");
        relationship.put("calleeId", "42\u001fphp:app/Service.php#run");

        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        accumulator.merge(new CallGraphFilePayload(
                "app/Controller.php",
                "App\\Controller",
                Collections.singletonList(node),
                Collections.singletonList(relationship)));

        service.replaceProjectCallGraphFiles(
                42L,
                Collections.singletonList("app/Controller.php"),
                accumulator,
                "php-sast:run-1");

        InOrder order = inOrder(methodRepository, writeService);
        order.verify(methodRepository).deleteCallRelationshipsByFiles(
                eq(42L), eq(Collections.singletonList("app/Controller.php")));
        order.verify(methodRepository).deleteMethodsByFiles(
                eq(42L), eq(Collections.singletonList("app/Controller.php")));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<Map<String, Object>>> nodesCaptor =
                ArgumentCaptor.forClass(List.class);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<Map<String, Object>>> relationshipsCaptor =
                ArgumentCaptor.forClass(List.class);
        order.verify(writeService).mergeMethodNodes(nodesCaptor.capture());
        order.verify(writeService).mergeCallRelationships(relationshipsCaptor.capture());

        assertEquals(1, nodesCaptor.getValue().size());
        assertEquals("php-sast:run-1", nodesCaptor.getValue().get(0).get("graphBuildId"));
        assertEquals(1, relationshipsCaptor.getValue().size());
        assertEquals("php-sast:run-1", relationshipsCaptor.getValue().get(0).get("graphBuildId"));
    }

    @Test
    void incrementalReplaceWithEmptyAccumulatorOnlyDeletesAffectedSubgraph() {
        MethodRepository methodRepository = mock(MethodRepository.class);
        MethodCallGraphWriteService writeService = mock(MethodCallGraphWriteService.class);
        MethodCallGraphService service = new MethodCallGraphService(methodRepository, writeService);

        List<String> files = Arrays.asList("app/Deleted.php", "app/Removed.php");
        service.replaceProjectCallGraphFiles(42L, files, new CallGraphProjectAccumulator(), "php-sast:run-2");

        InOrder order = inOrder(methodRepository);
        order.verify(methodRepository).deleteCallRelationshipsByFiles(eq(42L), eq(files));
        order.verify(methodRepository).deleteMethodsByFiles(eq(42L), eq(files));
        verifyNoInteractions(writeService);
    }
}
