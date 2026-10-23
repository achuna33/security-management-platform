package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter;
import com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainEnvelopeBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * WorkerChainEnvelopeBuilder 组装测试（多语言链证据方案 PR-2）。
 * 覆盖三种输入形态（结构化 chains / Go 快照 / evidence trace）、入口解析优先级、
 * 链帽与 pathsTruncated、兼容投影字符串约束、per-finding 子图裁剪、无链兜底。
 */
class WorkerChainEnvelopeBuilderTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    // ------------------------------------------------------------------
    // 形态一：Node 结构化 chains
    // ------------------------------------------------------------------

    @Test
    void 结构化chains_投影与权威结构一致() {
        UnifiedFinding finding = baseFinding(FindingVerdict.PROVEN);
        Map<String, Object> chain = new LinkedHashMap<String, Object>();
        Map<String, Object> entry = new LinkedHashMap<String, Object>();
        entry.put("type", "HTTP_ROUTE");
        entry.put("ref", "GET /users");
        chain.put("entry", entry);
        chain.put("nodes", Arrays.asList(
                node("js:routes/users.js#file-scope#120", "routes/users.js", 120, null),
                node("js:services/db.js#queryBy", "services/db.js", 18, null)));
        chain.put("edges", Collections.singletonList(edge(
                "js:routes/users.js#file-scope#120", "js:services/db.js#queryBy", 124)));
        finding.setChains(Collections.singletonList(chain));

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                null, finding, "javascript", "NODE_SAST", null);

        assertEquals("worker-call-graph/v2", envelope.get("schemaVersion"));
        List<?> chains = (List<?>) envelope.get("chains");
        assertEquals(1, chains.size());
        // 兼容投影：主链 relationship + 全链 paths
        assertEquals("w0->w1", envelope.get("relationship"));
        List<?> paths = (List<?>) envelope.get("paths");
        assertEquals(1, paths.size());
        assertEquals("p0->p1", ((Map<?, ?>) paths.get(0)).get("relationship"));
        // 投影属性值全字符串（line 转字符串）
        Map<?, ?> w0 = (Map<?, ?>) envelope.get("w0");
        Map<?, ?> props = (Map<?, ?>) w0.get("properties");
        assertEquals("120", props.get("line"));
        for (Map.Entry<?, ?> prop : props.entrySet()) {
            assertTrue(prop.getValue() instanceof String,
                    "投影属性必须全字符串: " + prop.getKey());
        }
        // JS 无参数类型 → LOGICAL_ID
        Map<?, ?> quality = (Map<?, ?>) envelope.get("keyQuality");
        assertEquals("LOGICAL_ID", quality.get("level"));
        // 适配回读：v2 信封 → AuditChain 可落 audit_chain（闭环自证）
        String json = MAPPER.valueToTree(envelope).toString();
        assertTrue(WorkerChainAdapter.isWorkerChainEnvelope(json));
        assertEquals(1, WorkerChainAdapter.fromCallGraphJson(json,
                com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef.builder()
                        .file(finding.getFile()).method(finding.getMethodName()).line(finding.getLine()).build(),
                finding.getRuleCode(), finding.getRuleVersion()).size());
    }

    // ------------------------------------------------------------------
    // 形态二：Go 快照 chains + evidence 补全 + sourceKind 入口
    // ------------------------------------------------------------------

    @Test
    void Go快照chains_evidence补全节点_入口按sourceKind映射() {
        UnifiedFinding finding = baseFinding(FindingVerdict.PROVEN);
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("nodes", Arrays.asList(
                "demo/internal/api.handler", "demo/internal/db.QueryUser"));
        snapshot.put("verdict", "PROVEN");
        finding.setChains(Collections.singletonList(snapshot));
        finding.setEvidence(Arrays.asList(
                evidenceStep(1, "TAINT_SOURCE", "demo/internal/api.handler", "internal/api/api.go", 20,
                        sourceKindAttrs("WEB_REQUEST")),
                evidenceStep(2, "SINK", "demo/internal/db.QueryUser", "internal/db/db.go", 30, null)));

        Map<String, Object> workerGraph = new LinkedHashMap<String, Object>();
        workerGraph.put("nodes", Arrays.asList(
                graphNode("demo/internal/api.handler", "api.handler", "internal/api/api.go"),
                graphNode("demo/internal/db.QueryUser", "db.QueryUser", "internal/db/db.go"),
                graphNode("demo/internal/unrelated.Other", "other", "internal/x.go")));
        workerGraph.put("edges", Arrays.asList(
                graphEdge("demo/internal/api.handler", "demo/internal/db.QueryUser", 22),
                graphEdge("demo/internal/api.handler", "demo/internal/unrelated.Other", 99)));

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                workerGraph, finding, "go", "GO_DEEP", null);

        List<?> chains = (List<?>) envelope.get("chains");
        assertEquals(1, chains.size());
        Map<?, ?> outChain = (Map<?, ?>) chains.get(0);
        // 入口：routes 缺席 → evidence[0].sourceKind=WEB_REQUEST → HTTP_ROUTE
        Map<?, ?> entry = (Map<?, ?>) outChain.get("entry");
        assertEquals("HTTP_ROUTE", entry.get("type"));
        assertEquals("WEB_REQUEST", entry.get("ref"));
        // 节点补全：file/line/name 从 evidence + workerGraph 填充
        List<?> nodes = (List<?>) outChain.get("nodes");
        Map<?, ?> first = (Map<?, ?>) nodes.get(0);
        assertEquals("internal/api/api.go", first.get("file"));
        assertEquals(20, first.get("line"));
        assertEquals("api.handler", first.get("name"));
        // 边从节点序补全，callSiteLine 从 workerGraph 查到 22
        List<?> edges = (List<?>) outChain.get("edges");
        assertEquals(1, edges.size());
        assertEquals(22, ((Map<?, ?>) edges.get(0)).get("callSiteLine"));
        // 子图裁剪：种子闭包内 2 节点 1 边（unrelated 被剔除）
        Map<?, ?> subgraph = (Map<?, ?>) envelope.get("workerGraph");
        assertEquals(2, ((List<?>) subgraph.get("nodes")).size());
        assertEquals(1, ((List<?>) subgraph.get("edges")).size());
        Map<?, ?> stats = (Map<?, ?>) subgraph.get("workerGraphStats");
        assertEquals(3, stats.get("totalNodes"));
        assertEquals(1, stats.get("subgraphEdges"));
    }

    // ------------------------------------------------------------------
    // 形态三：C# evidence trace（mapper 补 trace→EvidenceStep 后）
    // ------------------------------------------------------------------

    @Test
    void evidenceTrace折叠_同帧连续步合并_路由精确匹配入口() {
        UnifiedFinding finding = baseFinding(FindingVerdict.PROVEN);
        finding.setFile("Controllers/UserController.cs");
        finding.setMethodName("Search");
        finding.setEvidence(Arrays.asList(
                evidenceStep(1, "source", "csharp:Controllers/UserController.cs#UserController.Search",
                        "Controllers/UserController.cs", 33, null),
                evidenceStep(2, "propagation", "csharp:Controllers/UserController.cs#UserController.Search",
                        "Controllers/UserController.cs", 34, null),   // 同帧：折叠
                evidenceStep(3, "sink", "csharp:Services/UserService.cs#UserService.Find",
                        "Services/UserService.cs", 20, null)));

        Map<String, Object> route = new LinkedHashMap<String, Object>();
        route.put("httpMethod", "GET");
        route.put("uri", "/api/user/search");
        route.put("action", "UserController.Search");
        route.put("file", "Controllers/UserController.cs");

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                null, finding, "csharp", "CSHARP_SAST", Collections.singletonList(route));

        List<?> chains = (List<?>) envelope.get("chains");
        assertEquals(1, chains.size());
        List<?> nodes = (List<?>) ((Map<?, ?>) chains.get(0)).get("nodes");
        assertEquals(2, nodes.size()); // 同帧连续步合并
        Map<?, ?> entry = (Map<?, ?>) ((Map<?, ?>) chains.get(0)).get("entry");
        assertEquals("HTTP_ROUTE", entry.get("type"));
        assertEquals("GET /api/user/search", entry.get("ref"));
        // sink 引用最后一个携带 logicalId 的步
        Map<?, ?> sink = (Map<?, ?>) envelope.get("sink");
        assertEquals("csharp:Services/UserService.cs#UserService.Find", sink.get("logicalId"));
    }

    @Test
    void 路由不匹配文件时_退回sourceKind或UNKNOWN() {
        UnifiedFinding finding = baseFinding(FindingVerdict.CANDIDATE);
        finding.setEvidence(Collections.singletonList(
                evidenceStep(1, "source", "csharp:Controllers/Uc.cs#Uc.Search",
                        "Controllers/Uc.cs", 10, null)));
        Map<String, Object> route = new LinkedHashMap<String, Object>();
        route.put("httpMethod", "GET");
        route.put("uri", "/api/other");
        route.put("action", "UserController.Search");
        route.put("file", "Controllers/OtherController.cs"); // 文件不匹配 → 不采纳

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                null, finding, "csharp", "CSHARP_SAST", Collections.singletonList(route));

        Map<?, ?> entry = (Map<?, ?>) ((Map<?, ?>) ((List<?>) envelope.get("chains")).get(0)).get("entry");
        assertEquals("UNKNOWN", entry.get("type"));
    }

    // ------------------------------------------------------------------
    // 链帽 / 无链兜底 / sanitizers
    // ------------------------------------------------------------------

    @Test
    void 超过链帽_截断并标BOUNDED与pathsTruncated() {
        UnifiedFinding finding = baseFinding(FindingVerdict.PROVEN);
        List<Map<String, Object>> chains = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < WorkerChainEnvelopeBuilder.CHAIN_CAP + 3; i++) {
            Map<String, Object> chain = new LinkedHashMap<String, Object>();
            chain.put("nodes", Arrays.asList("js:a.js#f" + i, "js:b.js#g" + i));
            chains.add(chain);
        }
        finding.setChains(chains);

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                null, finding, "javascript", "NODE_SAST", null);

        assertEquals(WorkerChainEnvelopeBuilder.CHAIN_CAP, ((List<?>) envelope.get("chains")).size());
        assertEquals(Boolean.TRUE, envelope.get("pathsTruncated"));
        Map<?, ?> coverage = (Map<?, ?>) ((Map<?, ?>) ((List<?>) envelope.get("chains")).get(0)).get("coverage");
        assertEquals("BOUNDED", coverage.get("status"));
        assertEquals("CHAINS", coverage.get("boundKind"));
        assertEquals(WorkerChainEnvelopeBuilder.CHAIN_CAP, coverage.get("boundValue"));
    }

    @Test
    void 无链无trace_单节点兜底可解释() {
        UnifiedFinding finding = baseFinding(FindingVerdict.CANDIDATE);
        finding.setEvidence(Collections.singletonList(
                evidenceStep(1, "sink", "csharp:X.cs#A.M", "X.cs", 5, null)));

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                null, finding, "csharp", "CSHARP_SAST", null);

        List<?> chains = (List<?>) envelope.get("chains");
        assertEquals(1, chains.size());
        List<?> nodes = (List<?>) ((Map<?, ?>) chains.get(0)).get("nodes");
        assertEquals(1, nodes.size()); // 单节点
        Map<?, ?> coverage = (Map<?, ?>) ((Map<?, ?>) chains.get(0)).get("coverage");
        assertEquals("BOUNDED", coverage.get("status"));
        assertEquals("NO_TAINT_PATH", coverage.get("reason"));
    }

    @Test
    void 旧worker无evidence_信封带LEGACY_WORKER可解释标注() {
        UnifiedFinding finding = baseFinding(FindingVerdict.CANDIDATE);
        finding.setEvidence(null);
        finding.setChains(null);

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                null, finding, "node", "NODE_SAST", null);

        assertEquals(0, ((List<?>) envelope.get("chains")).size());
        Map<?, ?> coverage = (Map<?, ?>) envelope.get("coverage");
        assertEquals("BOUNDED", coverage.get("status"));
        assertEquals("LEGACY_WORKER", coverage.get("reason"));
        assertNull(envelope.get("relationship"));
    }

    @Test
    void finding级sanitizers合并进链() {
        UnifiedFinding finding = baseFinding(FindingVerdict.SANITIZED);
        finding.setSanitizers(Arrays.asList("SqlParameter", "HtmlEncoder.Encode"));
        finding.setEvidence(Collections.singletonList(
                evidenceStep(1, "sink", "csharp:X.cs#A.M", "X.cs", 5, null)));

        Map<String, Object> envelope = WorkerChainEnvelopeBuilder.buildEnvelope(
                null, finding, "csharp", "CSHARP_SAST", null);

        Map<?, ?> chain = (Map<?, ?>) ((List<?>) envelope.get("chains")).get(0);
        List<?> sanitizers = (List<?>) chain.get("sanitizers");
        assertEquals(2, sanitizers.size());
        assertTrue(sanitizers.contains("SqlParameter"));
        assertEquals("SANITIZED", chain.get("verdict"));
    }

    // ------------------------------------------------------------------
    // 工具
    // ------------------------------------------------------------------

    private static UnifiedFinding baseFinding(FindingVerdict verdict) {
        return UnifiedFinding.builder()
                .findingKey("fk-1")
                .projectId(7L)
                .auditTaskId(42L)
                .engine("GO_DEEP")
                .ruleCode("rule-x")
                .ruleVersion("v1")
                .file("src/a.go")
                .line(10)
                .methodName("Handler")
                .proofStatus(verdict)
                .confidenceScore(0.9d)
                .build();
    }

    private static Map<String, Object> node(String logicalId, String file, Integer line, List<String> paramTypes) {
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", logicalId);
        if (file != null) {
            node.put("file", file);
        }
        if (line != null) {
            node.put("line", line);
        }
        if (paramTypes != null) {
            node.put("paramTypes", paramTypes);
        }
        return node;
    }

    private static Map<String, Object> edge(String from, String to, Integer callSiteLine) {
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("from", from);
        edge.put("to", to);
        edge.put("kind", "STATIC_CALL");
        edge.put("callSiteLine", callSiteLine);
        return edge;
    }

    private static EvidenceStep evidenceStep(int sequence, String kind, String logicalId,
                                             String file, Integer line, Map<String, Object> attributes) {
        return EvidenceStep.builder()
                .sequence(sequence)
                .kind(kind)
                .role(kind)
                .file(file)
                .line(line)
                .methodName(logicalId.substring(logicalId.lastIndexOf('#') + 1))
                .logicalId(logicalId)
                .attributes(attributes)
                .build();
    }

    private static Map<String, Object> sourceKindAttrs(String sourceKind) {
        Map<String, Object> attrs = new LinkedHashMap<String, Object>();
        attrs.put("sourceKind", sourceKind);
        return attrs;
    }

    private static Map<String, Object> graphNode(String logicalId, String name, String file) {
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", logicalId);
        node.put("name", name);
        node.put("file", file);
        return node;
    }

    private static Map<String, Object> graphEdge(String caller, String callee, int line) {
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("callerLogicalId", caller);
        edge.put("calleeLogicalId", callee);
        edge.put("line", Integer.valueOf(line));
        return edge;
    }
}
