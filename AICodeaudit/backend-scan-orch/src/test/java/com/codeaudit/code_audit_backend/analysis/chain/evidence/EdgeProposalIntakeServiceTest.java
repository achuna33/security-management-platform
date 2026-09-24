package com.codeaudit.code_audit_backend.analysis.chain.evidence;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.analysis.chain.graph.Neo4jAdjacencyProvider;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter;
import com.codeaudit.code_audit_backend.model.AuditEdgeProposalEntity;
import com.codeaudit.code_audit_backend.repository.AuditEdgeProposalRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * S4/TODO-072 深接线：边提议收口——VERIFIED 注入（origin=LLM_PROPOSED 带证据）、
 * 图已核只留痕不重写、REJECTED 留痕不入图、图设施缺席降级。
 */
class EdgeProposalIntakeServiceTest {

    private static final EdgeEvidenceVerifier.InMemoryCodeSource CODE =
            new EdgeEvidenceVerifier.InMemoryCodeSource()
                    .add("src/routes.java",
                            "@GetMapping(\"/api/order\")",
                            "public ResponseEntity<Order> create(OrderRequest req) {",
                            "    return orderService.handle(req);",
                            "}");

    private static EdgeEvidenceVerifier.EdgeProposal proposal(String from, String to, String kind,
                                                               String file, int line, String snippet) {
        return EdgeEvidenceVerifier.EdgeProposal.builder()
                .fromKey(from).toKey(to).kind(kind)
                .evidenceFile(file).evidenceLineStart(line).evidenceLineEnd(line)
                .evidenceSnippet(snippet)
                .build();
    }

    @Test
    void 文件证据通过_注入LLM_PROPOSED边_留痕VERIFIED_INJECTED() {
        UnionGraphEdgeWriter writer = mock(UnionGraphEdgeWriter.class);
        AuditEdgeProposalRepository repo = mock(AuditEdgeProposalRepository.class);
        EdgeProposalIntakeService service = new EdgeProposalIntakeService(
                writer, null, repo, new ObjectMapper(), true);

        List<EdgeProposalIntakeService.IntakeResult> results = service.submit(7L, 99L, "glm-test",
                Collections.singletonList(proposal("com.foo.OrderController#create",
                        "com.foo.OrderService#handle", "STATIC_CALL",
                        "src/routes.java", 3, "orderService.handle(req);")),
                CODE);

        assertEquals(1, results.size());
        assertTrue(results.get(0).injected);
        assertEquals(EdgeProposalIntakeService.STATUS_VERIFIED_INJECTED, results.get(0).status);
        verify(writer).writeProposedEdge(anyString(), anyString(), anyString(), anyString(),
                any(), any());
        // 留痕记录
        ArgumentCaptor<AuditEdgeProposalEntity> captor =
                ArgumentCaptor.forClass(AuditEdgeProposalEntity.class);
        verify(repo).save(captor.capture());
        assertEquals(EdgeProposalIntakeService.STATUS_VERIFIED_INJECTED, captor.getValue().getStatus());
        assertEquals("LLM_PROPOSED", captor.getValue().getOrigin());
        assertTrue(captor.getValue().getEvidenceJson().contains("src/routes.java"));
    }

    @Test
    void 图已核_不重写边_留痕CORROBORATED() {
        UnionGraphEdgeWriter writer = mock(UnionGraphEdgeWriter.class);
        Neo4jAdjacencyProvider adjacency = mock(Neo4jAdjacencyProvider.class);
        when(adjacency.callersOf("com.foo.B#b")).thenReturn(Arrays.asList(
                CallGraphAdjacency.CallerEdge.builder()
                        .fromKey("com.foo.A#a").kind("STATIC_CALL")
                        .origin("SAST_SEEDED").heuristic(false).build()));
        EdgeProposalIntakeService service = new EdgeProposalIntakeService(
                writer, adjacency, mock(AuditEdgeProposalRepository.class), new ObjectMapper(), true);

        List<EdgeProposalIntakeService.IntakeResult> results = service.submit(7L, 99L, "m",
                Collections.singletonList(proposal("com.foo.A#a", "com.foo.B#b",
                        "STATIC_CALL", null, 1, null)),
                CODE);

        assertEquals(EdgeProposalIntakeService.STATUS_VERIFIED_CORROBORATED, results.get(0).status);
        assertFalse(results.get(0).injected);
        verify(writer, never()).writeProposedEdge(anyString(), anyString(), anyString(),
                anyString(), any(), any());
    }

    @Test
    void 幻觉边_拒绝留痕不入图() {
        UnionGraphEdgeWriter writer = mock(UnionGraphEdgeWriter.class);
        AuditEdgeProposalRepository repo = mock(AuditEdgeProposalRepository.class);
        EdgeProposalIntakeService service = new EdgeProposalIntakeService(
                writer, null, repo, new ObjectMapper(), true);

        List<EdgeProposalIntakeService.IntakeResult> results = service.submit(7L, 99L, "m",
                Arrays.asList(
                        proposal("a", "b", "REFLECTION", "src/not-exist.java", 1, "Class.forName"),
                        proposal("a", "b", "STATIC_CALL", "src/routes.java", 1, "完全无关片段")),
                CODE);

        assertEquals(2, results.size());
        assertEquals(EdgeProposalIntakeService.STATUS_REJECTED_PREFIX + "FILE_NOT_FOUND",
                results.get(0).status);
        assertEquals(EdgeProposalIntakeService.STATUS_REJECTED_PREFIX + "SNIPPET_NOT_FOUND",
                results.get(1).status);
        verify(writer, never()).writeProposedEdge(anyString(), anyString(), anyString(),
                anyString(), any(), any());
        verify(repo, org.mockito.Mockito.times(2)).save(any(AuditEdgeProposalEntity.class));
    }

    @Test
    void 图设施缺席_验证通过但不注入_留痕SKIPPED_无代码源文件证据诚实拒绝() {
        EdgeProposalIntakeService service = new EdgeProposalIntakeService(
                null, null, mock(AuditEdgeProposalRepository.class), new ObjectMapper(), true);
        List<EdgeProposalIntakeService.IntakeResult> results = service.submit(7L, 99L, "m",
                Collections.singletonList(proposal("com.foo.OrderController#create",
                        "com.foo.OrderService#handle", "STATIC_CALL",
                        "src/routes.java", 3, "orderService.handle(req);")),
                CODE);
        assertEquals(EdgeProposalIntakeService.STATUS_VERIFIED_INJECTED + "_SKIPPED",
                results.get(0).status);

        // 无代码源：文件类证据 FILE_NOT_FOUND（诚实降级，不留虚假通过）
        List<EdgeProposalIntakeService.IntakeResult> noSource = service.submit(7L, 99L, "m",
                Collections.singletonList(proposal("com.foo.OrderController#create",
                        "com.foo.OrderService#handle", "STATIC_CALL",
                        "src/routes.java", 3, "orderService.handle(req);")),
                null);
        assertEquals(EdgeProposalIntakeService.STATUS_REJECTED_PREFIX + "FILE_NOT_FOUND",
                noSource.get(0).status);
    }

    @Test
    void 空提议零交互() {
        EdgeProposalIntakeService service = new EdgeProposalIntakeService(
                mock(UnionGraphEdgeWriter.class), null,
                mock(AuditEdgeProposalRepository.class), new ObjectMapper(), true);
        assertTrue(service.submit(7L, 99L, "m", null, CODE).isEmpty());
        assertTrue(service.submit(7L, 99L, "m", Collections.<EdgeEvidenceVerifier.EdgeProposal>emptyList(),
                CODE).isEmpty());
    }
}
