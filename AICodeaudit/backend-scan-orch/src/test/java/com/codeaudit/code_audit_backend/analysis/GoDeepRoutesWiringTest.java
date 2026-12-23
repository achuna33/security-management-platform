package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;

/**
 * Go 引擎产出的 routes facts（路由注册表）在 Java 侧的两处消费：finding 链信封的入口、项目图的入口节点。
 * 此前 GO_DEEP 是唯一不把路由表交给链信封的 worker 语言，注册 handler 的链入口只能落到
 * evidence sourceKind 的粗粒度形态（WEB_REQUEST），图上也看不到「谁被注册到了哪条路由」。
 */
@ExtendWith(MockitoExtension.class)
class GoDeepRoutesWiringTest {

    private static final String HANDLER = "demo/internal/api.listUsers func(c *gin.Context)";
    private static final String SINK = "demo/internal/db.QueryUser func(q string) *Rows";

    @Mock
    private FindingEvidencePersistenceService findingEvidencePersistenceService;
    @Mock
    private MethodCallGraphService methodCallGraphService;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void 路由表在场_链首节点是注册的handler时入口取具体路由() throws Exception {
        GoDeepFindingPersistenceService service =
                new GoDeepFindingPersistenceService(findingEvidencePersistenceService, objectMapper);
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "goChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "evidenceOnlyVerdicts", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-go-r1").projectId(7L).taskId(42L).build();
        UnifiedFinding finding = finding();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-go-r1")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.GO_DEEP)
                .findings(Collections.singletonList(finding))
                .callGraph(callGraph(true))
                .build();

        service.persist(request, result);

        ArgumentCaptor<String> callGraphCaptor = ArgumentCaptor.forClass(String.class);
        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                callGraphCaptor.capture(), anyBoolean());
        JsonNode envelope = objectMapper.readTree(callGraphCaptor.getValue());
        assertEquals("worker-call-graph/v2", envelope.path("schemaVersion").asText());
        JsonNode entry = envelope.path("chains").get(0).path("entry");
        assertEquals("HTTP_ROUTE", entry.path("type").asText());
        assertEquals("GET /api/v1/users", entry.path("ref").asText());

        // 闭环自证：v2 信封经适配器落 audit_chain，入口为具体的 HTTP 路由
        List<AuditChain> chains = WorkerChainAdapter.fromCallGraphJson(callGraphCaptor.getValue(),
                MethodRef.builder().file(finding.getFile()).method(finding.getMethodName())
                        .line(finding.getLine()).build(),
                finding.getRuleCode(), finding.getRuleVersion());
        assertEquals(EntryPointType.HTTP_ROUTE, chains.get(0).getEntry().getType());
    }

    @Test
    void 没有路由表时沿用evidence来源的粗粒度入口() throws Exception {
        GoDeepFindingPersistenceService service =
                new GoDeepFindingPersistenceService(findingEvidencePersistenceService, objectMapper);
        ReflectionTestUtils.setField(service, "workerChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "goChainEvidenceEnabled", Boolean.TRUE);
        ReflectionTestUtils.setField(service, "evidenceOnlyVerdicts", Boolean.TRUE);

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-go-r2").projectId(7L).taskId(42L).build();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-go-r2")
                .state(AnalysisState.COMPLETED)
                .completeness(AnalysisCompleteness.COMPLETE)
                .engine(AnalysisEngineCodes.GO_DEEP)
                .findings(Collections.singletonList(finding()))
                .callGraph(callGraph(false))
                .build();

        service.persist(request, result);

        ArgumentCaptor<String> callGraphCaptor = ArgumentCaptor.forClass(String.class);
        verify(findingEvidencePersistenceService).persist(anyString(), any(UnifiedFinding.class),
                callGraphCaptor.capture(), anyBoolean());
        JsonNode entry = objectMapper.readTree(callGraphCaptor.getValue()).path("chains").get(0).path("entry");
        assertEquals("HTTP_ROUTE", entry.path("type").asText());
        assertEquals("WEB_REQUEST", entry.path("ref").asText());
    }

    @Test
    void routesOf_只收列表里的行_空或非列表为null() {
        assertNull(GoDeepFindingPersistenceService.routesOf(null));
        assertNull(GoDeepFindingPersistenceService.routesOf(Collections.<String, Object>emptyMap()));
        assertNull(GoDeepFindingPersistenceService.routesOf(
                Collections.<String, Object>singletonMap("routes", "not-a-list")));
        assertNull(GoDeepFindingPersistenceService.routesOf(Collections.<String, Object>singletonMap("routes",
                Collections.emptyList())));

        Map<String, Object> route = new LinkedHashMap<String, Object>();
        route.put("method", "GET");
        List<Map<String, Object>> rows = GoDeepFindingPersistenceService.routesOf(
                Collections.<String, Object>singletonMap("routes", Arrays.asList(route, "junk")));
        assertEquals(1, rows.size());
        assertEquals("GET", rows.get(0).get("method"));
    }

    @Test
    void 路由表落图_合成路由节点与binding边_handler不在图上则不构造() {
        GoDeepCallGraphPersistenceService service = new GoDeepCallGraphPersistenceService(methodCallGraphService);

        Map<String, Object> graph = callGraph(true);
        service.persist(7L, "run-go-r3", graph);

        ArgumentCaptor<CallGraphProjectAccumulator> captor = ArgumentCaptor.forClass(CallGraphProjectAccumulator.class);
        verify(methodCallGraphService).persistProjectCallGraph(eq(7L), captor.capture(), isNull(), eq("go-deep:run-go-r3"));
        List<Map<String, Object>> nodes = captor.getValue().getMethodNodesList();
        List<Map<String, Object>> edges = captor.getValue().getRelationshipsList();

        // 两个真实节点 + 一个路由合成节点（handler 不在图上的那条路由不构造）
        assertEquals(3, nodes.size());
        Map<String, Object> routeNode = null;
        for (Map<String, Object> node : nodes) {
            if (String.valueOf(node.get("logicalId")).startsWith(
                    GoDeepCallGraphPersistenceService.ROUTE_SYNTHETIC_PREFIX)) {
                routeNode = node;
            }
        }
        assertTrue(routeNode != null, "路由合成节点应落图");
        assertEquals("go-route:GET /api/v1/users", routeNode.get("logicalId"));
        assertEquals(Boolean.TRUE, routeNode.get("synthetic"));
        assertEquals("go", routeNode.get("language"));
        assertEquals("http-route", routeNode.get("className"));

        // 真实调用边 + 一条 route-binding 边
        assertEquals(2, edges.size());
        int bindings = 0;
        for (Map<String, Object> edge : edges) {
            if ("route-binding".equals(edge.get("callType"))) {
                bindings++;
                assertEquals(routeNode.get("id"), edge.get("callerId"));
                assertEquals(Collections.singletonList("GO_WORKER"), edge.get("sources"));
            }
        }
        assertEquals(1, bindings);
    }

    private static Map<String, Object> callGraph(boolean withRoutes) {
        Map<String, Object> handler = new LinkedHashMap<String, Object>();
        handler.put("logicalId", HANDLER);
        handler.put("name", "listUsers");
        handler.put("file", "internal/api/api.go");
        Map<String, Object> sink = new LinkedHashMap<String, Object>();
        sink.put("logicalId", SINK);
        sink.put("name", "QueryUser");
        sink.put("file", "internal/db/db.go");
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("callerId", HANDLER);
        edge.put("calleeId", SINK);
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Arrays.asList(handler, sink));
        graph.put("edges", Collections.singletonList(edge));
        if (withRoutes) {
            Map<String, Object> registered = new LinkedHashMap<String, Object>();
            registered.put("method", "GET");
            registered.put("path", "/api/v1/users");
            registered.put("handlerLogicalId", HANDLER);
            registered.put("framework", "gin");
            registered.put("file", "internal/api/api.go");
            registered.put("line", 16);
            Map<String, Object> orphan = new LinkedHashMap<String, Object>();
            orphan.put("method", "POST");
            orphan.put("path", "/api/v1/missing");
            orphan.put("handlerLogicalId", "demo/internal/missing.handler func()");
            graph.put("routes", Arrays.asList(registered, orphan));
        }
        return graph;
    }

    private static UnifiedFinding finding() {
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        chain.put("nodes", Arrays.asList(HANDLER, SINK));
        chain.put("verdict", "PROVEN");
        Map<String, Object> sourceAttrs = new LinkedHashMap<String, Object>();
        sourceAttrs.put("sourceKind", "WEB_REQUEST");
        EvidenceStep source = EvidenceStep.builder()
                .sequence(1).kind("TAINT_SOURCE").role("SOURCE")
                .file("internal/api/api.go").line(16)
                .methodName("listUsers").logicalId(HANDLER)
                .attributes(sourceAttrs).build();
        EvidenceStep sink = EvidenceStep.builder()
                .sequence(2).kind("SINK").role("SINK")
                .file("internal/db/db.go").line(30)
                .methodName("QueryUser").logicalId(SINK).build();
        return UnifiedFinding.builder()
                .findingKey("go-fk-routes")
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
                .chains(Collections.singletonList(chain))
                .build();
    }
}
