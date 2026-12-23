package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainEnvelopeBuilder;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 非 HTTP 入口的入口族（Python worker 2026-12 起新增 WebSocket / gRPC / GraphQL / Celery 任务入口）：
 * 这些类型在 {@link EntryPointType} 里没有独立枚举值，此前在适配器里一律落 UNKNOWN，
 * 入口族（曝光面优先级）在链上丢失；路由表里的非 HTTP 动词行也被一律记成 HTTP_ROUTE。
 */
class NonHttpEntryPointTypeTest {

    private static final String HANDLER = "python:gql.py#Query.resolve_user";

    @Test
    void fromWire_mapsEnumNamesAndWorkerSemanticTypes() {
        assertEquals(EntryPointType.HTTP_ROUTE, EntryPointType.fromWire("HTTP_ROUTE"));
        assertEquals(EntryPointType.MQ_LISTENER, EntryPointType.fromWire("mq_listener"));
        // WebSocket / GraphQL 经 HTTP 暴露 → HTTP_ROUTE；gRPC → RPC；Celery 任务 → 队列消费
        assertEquals(EntryPointType.HTTP_ROUTE, EntryPointType.fromWire("WEBSOCKET"));
        assertEquals(EntryPointType.HTTP_ROUTE, EntryPointType.fromWire("websocket"));
        assertEquals(EntryPointType.HTTP_ROUTE, EntryPointType.fromWire("GRAPHQL"));
        assertEquals(EntryPointType.RPC, EntryPointType.fromWire("GRPC"));
        assertEquals(EntryPointType.MQ_LISTENER, EntryPointType.fromWire("CELERY_TASK"));
        // 不认识的类型仍回 UNKNOWN，不猜
        assertEquals(EntryPointType.UNKNOWN, EntryPointType.fromWire("SOMETHING_NEW"));
        assertEquals(EntryPointType.UNKNOWN, EntryPointType.fromWire(" "));
        assertEquals(EntryPointType.UNKNOWN, EntryPointType.fromWire(null));
    }

    @Test
    void adapter_keepsExposureFamilyForWorkerEntryTypes() {
        assertEquals(EntryPointType.HTTP_ROUTE, adaptEntryType("WEBSOCKET", "WS /ws"));
        assertEquals(EntryPointType.HTTP_ROUTE, adaptEntryType("GRAPHQL", "Query.resolve_user"));
        assertEquals(EntryPointType.RPC, adaptEntryType("GRPC", "GRPC ItemServicer/GetItem"));
        assertEquals(EntryPointType.MQ_LISTENER, adaptEntryType("CELERY_TASK", "render_report"));
        assertEquals(EntryPointType.UNKNOWN, adaptEntryType("SOMETHING_NEW", "x"));
    }

    @Test
    void builder_routeRowsWithNonHttpVerbsKeepTheirType() throws Exception {
        Map<String, Object> callGraph = new LinkedHashMap<String, Object>();
        callGraph.put("nodes", Collections.singletonList(node(HANDLER)));
        callGraph.put("edges", Collections.emptyList());
        callGraph.put("routes", Collections.singletonList(route("GRAPHQL", "Query.resolve_user")));

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                callGraph, finding(HANDLER), "python", "PYTHON_SAST", routesOf(callGraph));

        Map<?, ?> entry = (Map<?, ?>) ((Map<?, ?>) ((List<?>) envelope.get("chains")).get(0)).get("entry");
        assertEquals("GRAPHQL", entry.get("type"), "非 HTTP 动词的路由行不得记成 HTTP_ROUTE");
        assertEquals("GRAPHQL Query.resolve_user", entry.get("ref"));
        // 闭环：信封经适配器落到 HTTP_ROUTE 族（GraphQL 经 HTTP 暴露），ref 原文保留
        AuditChain chain = WorkerChainAdapter.fromCallGraphJson(new ObjectMapper().writeValueAsString(envelope),
                MethodRef.builder().file("gql.py").method("Query.resolve_user").line(13).build(),
                "python-sql-injection-raw-execute", "v1").get(0);
        assertEquals(EntryPointType.HTTP_ROUTE, chain.getEntry().getType());
        assertEquals("GRAPHQL Query.resolve_user", chain.getEntry().getRef());

        // HTTP 动词仍是 HTTP_ROUTE；队列任务行归 MQ_LISTENER 族
        Map<String, Object> httpGraph = new LinkedHashMap<String, Object>();
        httpGraph.put("nodes", Collections.singletonList(node(HANDLER)));
        httpGraph.put("edges", Collections.emptyList());
        httpGraph.put("routes", Arrays.asList(route("GET", "/user"), route("TASK", "render_report")));
        List<Map<String, Object>> routes = routesOf(httpGraph);
        Map<?, ?> httpEntry = entryOf(WorkerChainEnvelopeBuilder.buildEnvelope(
                httpGraph, finding(HANDLER), "python", "PYTHON_SAST", routes));
        assertEquals("HTTP_ROUTE", httpEntry.get("type"));
        assertEquals("GET /user", httpEntry.get("ref"));

        Map<String, Object> taskGraph = new LinkedHashMap<String, Object>();
        taskGraph.put("nodes", Collections.singletonList(node("python:tasks.py#render_report")));
        taskGraph.put("edges", Collections.emptyList());
        Map<String, Object> taskRoute = route("TASK", "render_report");
        taskRoute.put("handlerLogicalId", "python:tasks.py#render_report");
        List<Map<String, Object>> taskRoutes = Collections.singletonList(taskRoute);
        Map<?, ?> taskEntry = entryOf(WorkerChainEnvelopeBuilder.buildEnvelope(
                taskGraph, finding("python:tasks.py#render_report"), "python", "PYTHON_SAST", taskRoutes));
        assertEquals("TASK", taskEntry.get("type"));
    }

    @Test
    void sourceKindOfNonHttpEntriesMapsToTheirFamily() throws Exception {
        // 链不带 entry、路由表也没有：退到 evidence[0].attributes.sourceKind 的粗粒度映射
        Map<String, Object> callGraph = new LinkedHashMap<String, Object>();
        callGraph.put("nodes", Collections.singletonList(node(HANDLER)));
        callGraph.put("edges", Collections.emptyList());
        Map<?, ?> entry = entryOf(WorkerChainEnvelopeBuilder.buildEnvelope(
                callGraph, finding(HANDLER, "GRAPHQL_ARGUMENT"), "python", "PYTHON_SAST", null));
        assertEquals("HTTP_ROUTE", entry.get("type"));
    }

    private static EntryPointType adaptEntryType(String type, String ref) {
        String envelope = "{\"schemaVersion\":\"worker-call-graph/v2\",\"language\":\"python\",\"engine\":\"PYTHON_SAST\","
                + "\"sink\":{\"logicalId\":\"" + HANDLER + "\",\"file\":\"gql.py\",\"line\":13},"
                + "\"chains\":[{\"entry\":{\"type\":\"" + type + "\",\"ref\":\"" + ref + "\",\"logicalId\":\""
                + HANDLER + "\"},\"nodes\":[{\"logicalId\":\"" + HANDLER + "\",\"file\":\"gql.py\",\"line\":13}],"
                + "\"edges\":[],\"verdict\":\"PROVEN\",\"coverage\":{\"status\":\"COMPLETE\"}}]}";
        AuditChain chain = WorkerChainAdapter.fromCallGraphJson(envelope,
                MethodRef.builder().file("gql.py").method("Query.resolve_user").line(13).build(),
                "python-sql-injection-raw-execute", "v1").get(0);
        assertEquals(ref, chain.getEntry().getRef(), "ref 原文保留");
        return chain.getEntry().getType();
    }

    private static Map<?, ?> entryOf(Map<String, Object> envelope) {
        return (Map<?, ?>) ((Map<?, ?>) ((List<?>) envelope.get("chains")).get(0)).get("entry");
    }

    private static List<Map<String, Object>> routesOf(Map<String, Object> callGraph) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> routes = (List<Map<String, Object>>) callGraph.get("routes");
        return routes;
    }

    private static Map<String, Object> node(String logicalId) {
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", logicalId);
        node.put("name", "x");
        node.put("file", logicalId.substring("python:".length(), logicalId.indexOf('#')));
        return node;
    }

    private static Map<String, Object> route(String method, String path) {
        Map<String, Object> route = new LinkedHashMap<String, Object>();
        route.put("method", method);
        route.put("path", path);
        route.put("handlerLogicalId", HANDLER);
        return route;
    }

    private static UnifiedFinding finding(String logicalId) {
        return finding(logicalId, null);
    }

    private static UnifiedFinding finding(String logicalId, String sourceKind) {
        String file = logicalId.substring("python:".length(), logicalId.indexOf('#'));
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        chain.put("nodes", Collections.singletonList(logicalId));
        chain.put("verdict", "PROVEN");
        Map<String, Object> attributes = sourceKind == null
                ? Collections.<String, Object>emptyMap() : Collections.<String, Object>singletonMap("sourceKind", sourceKind);
        return UnifiedFinding.builder()
                .findingKey("py-fk-nonhttp")
                .engine("PYTHON_SAST")
                .ruleCode("python-sql-injection-raw-execute")
                .ruleVersion("v1")
                .title("SQL injection")
                .type("SQL_INJECTION")
                .severity("HIGH")
                .file(file).line(13)
                .methodName("resolve_user")
                .proofStatus(FindingVerdict.PROVEN)
                .evidence(Collections.singletonList(EvidenceStep.builder()
                        .sequence(1).kind("SINK").role("SINK").file(file).line(13)
                        .logicalId(logicalId).attributes(attributes).build()))
                .chains(Collections.singletonList(chain))
                .build();
    }
}
