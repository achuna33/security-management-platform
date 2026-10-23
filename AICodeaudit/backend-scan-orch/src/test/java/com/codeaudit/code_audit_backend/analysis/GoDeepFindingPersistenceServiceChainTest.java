package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;

/**
 * 多语言链证据 PR-5（Go）：开关开启时 GO_DEEP 产出 worker-call-graph/v2 信封——
 * finding.chains 快照 + evidence sourceKind 入口映射 + 单节点同帧链补齐；
 * 关闭时维持 go-call-graph/v1（现状行为等价）。
 */
@ExtendWith(MockitoExtension.class)
class GoDeepFindingPersistenceServiceChainTest {

    @Mock
    private FindingEvidencePersistenceService findingEvidencePersistenceService;

    private GoDeepFindingPersistenceService service;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        service = new GoDeepFindingPersistenceService(findingEvidencePersistenceService, objectMapper);
    }

    @Test
    void 开关开启_产出v2信封_入口映射与单节点链补齐() throws Exception {
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "goChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "evidenceOnlyVerdicts", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-go-1").projectId(7L).taskId(42L).build();
        UnifiedFinding finding = goFinding();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-go-1")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.GO_DEEP)
                .findings(Collections.singletonList(finding))
                .callGraph(goCallGraph())
                .build();

        service.persist(request, result);

        ArgumentCaptor<String> callGraphCaptor = ArgumentCaptor.forClass(String.class);
        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                callGraphCaptor.capture(), anyBoolean());
        JsonNode envelope = objectMapper.readTree(callGraphCaptor.getValue());
        assertEquals("worker-call-graph/v2", envelope.path("schemaVersion").asText());
        assertEquals("go", envelope.path("language").asText());

        // entry 由 evidence[0].attributes.sourceKind=WEB_REQUEST 映射 HTTP_ROUTE（G2）
        JsonNode entry = envelope.path("chains").get(0).path("entry");
        assertEquals("HTTP_ROUTE", entry.path("type").asText());
        assertEquals("WEB_REQUEST", entry.path("ref").asText());

        // 兼容投影在场（AI 提取器零改动消费）
        assertTrue(envelope.has("relationship"));
        assertTrue(envelope.path("paths").isArray());

        // 闭环自证：v2 信封经 WorkerChainAdapter 可落 audit_chain（含单节点链）
        List<AuditChain> chains = WorkerChainAdapter.fromCallGraphJson(callGraphCaptor.getValue(),
                MethodRef.builder().file(finding.getFile()).method(finding.getMethodName())
                        .line(finding.getLine()).build(),
                finding.getRuleCode(), finding.getRuleVersion());
        assertEquals(2, chains.size());
        assertEquals(EntryPointType.HTTP_ROUTE, chains.get(0).getEntry().getType());
        // 同帧单节点链（节点数=1）不再被丢弃
        assertTrue(chains.get(1).getEdges().isEmpty());
    }

    @Test
    void 开关关闭_维持v1信封现状() throws Exception {
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.FALSE);
        ReflectionTestUtils.setField(service, "goChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "evidenceOnlyVerdicts", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-go-2").projectId(7L).taskId(42L).build();
        UnifiedFinding finding = goFinding();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-go-2")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.GO_DEEP)
                .findings(Collections.singletonList(finding))
                .callGraph(goCallGraph())
                .build();

        service.persist(request, result);

        ArgumentCaptor<String> callGraphCaptor = ArgumentCaptor.forClass(String.class);
        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                callGraphCaptor.capture(), anyBoolean());
        JsonNode envelope = objectMapper.readTree(callGraphCaptor.getValue());
        assertEquals("go-call-graph/v1", envelope.path("schemaVersion").asText());
        assertTrue(envelope.has("workerGraph"));
    }

    private UnifiedFinding goFinding() {
        // 快照 1：跨函数两节点；快照 2：同帧单节点（此前被 ChainSnapshotAdapter 丢弃）
        Map<String, Object> crossFunction = new LinkedHashMap<String, Object>();
        crossFunction.put("nodes", Arrays.asList("demo/internal/api.handler", "demo/internal/db.QueryUser"));
        crossFunction.put("verdict", "PROVEN");
        Map<String, Object> sameFrame = new LinkedHashMap<String, Object>();
        sameFrame.put("nodes", Collections.singletonList("demo/internal/api.handlerExec"));
        sameFrame.put("verdict", "PROVEN");

        Map<String, Object> sourceAttrs = new LinkedHashMap<String, Object>();
        sourceAttrs.put("sourceKind", "WEB_REQUEST");
        EvidenceStep source = EvidenceStep.builder()
                .sequence(1).kind("TAINT_SOURCE").role("SOURCE")
                .file("internal/api/api.go").line(20)
                .methodName("handler").logicalId("demo/internal/api.handler")
                .attributes(sourceAttrs).build();
        EvidenceStep sink = EvidenceStep.builder()
                .sequence(2).kind("SINK").role("SINK")
                .file("internal/db/db.go").line(30)
                .methodName("QueryUser").logicalId("demo/internal/db.QueryUser").build();
        return UnifiedFinding.builder()
                .findingKey("go-fk-1")
                .engine(AnalysisEngineCodes.GO_DEEP)
                .engineVersion("go-analysis-worker/1")
                .algorithmVersion("go-deep-semantic/1")
                .ruleCode("go-sql-injection")
                .ruleVersion("v3")
                .title("SQL injection")
                .description("desc")
                .type("SQL_INJECTION")
                .severity("HIGH")
                .file("internal/db/db.go")
                .line(30)
                .methodName("QueryUser")
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(0.9d)
                .evidence(Arrays.asList(source, sink))
                .chains(Arrays.asList(crossFunction, sameFrame))
                .build();
    }

    private Map<String, Object> goCallGraph() {
        Map<String, Object> node1 = new LinkedHashMap<String, Object>();
        node1.put("logicalId", "demo/internal/api.handler");
        node1.put("name", "api.handler");
        node1.put("file", "internal/api/api.go");
        Map<String, Object> node2 = new LinkedHashMap<String, Object>();
        node2.put("logicalId", "demo/internal/db.QueryUser");
        node2.put("name", "db.QueryUser");
        node2.put("file", "internal/db/db.go");
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("callerLogicalId", "demo/internal/api.handler");
        edge.put("calleeLogicalId", "demo/internal/db.QueryUser");
        edge.put("line", Integer.valueOf(22));
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Arrays.asList(node1, node2));
        graph.put("edges", Collections.singletonList(edge));
        return graph;
    }
}
