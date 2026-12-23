package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.GraphTools;
import com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer;
import com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractPrompts;
import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4/TODO-072 深接线：图工具（expand_frontier/query_callers 经 AgentToolbox 分发、
 * 方向限制与预算）、proposed_edges 解析、断点前沿注入段文案。
 * CALLEES 方向见 {@link GraphToolsCalleesTest}；本类的 ADJACENCY 只实现上游，CALLEES 必须得到
 * UNSUPPORTED 引导语而不是空结果。
 */
class GraphToolsAndFrontierTest {

    // ------------------------------------------------------------------
    // 图工具
    // ------------------------------------------------------------------

    private static final CallGraphAdjacency ADJACENCY = new CallGraphAdjacency() {
        @Override
        public List<CallerEdge> callersOf(String nodeKey) {
            if (!"sink".equals(nodeKey)) {
                return Collections.emptyList();
            }
            List<CallerEdge> edges = new ArrayList<CallerEdge>();
            edges.add(CallerEdge.builder().fromKey("caller-a").kind("STATIC_CALL")
                    .origin("SAST_SEEDED").heuristic(false).build());
            edges.add(CallerEdge.builder().fromKey("caller-b").kind("DYNAMIC_DISPATCH")
                    .origin("SAST_SEEDED").heuristic(true).build());
            return edges;
        }

        @Override
        public EntryInfo entryInfoOf(String nodeKey) {
            return EntryInfo.builder().entry(false).type("INTERNAL").build();
        }
    };

    @Test
    void expandFrontier_返回调用者含溯源_注册进Toolbox可分发() {
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.expandFrontierTool(ADJACENCY))
                .register(GraphTools.queryCallersTool(ADJACENCY));
        JSONArray definitions = toolbox.definitions();
        assertEquals(2, definitions.size());

        JSONObject result = JSONObject.parseObject(
                toolbox.dispatch("expand_frontier", args("nodeKey", "sink")));
        assertEquals("CALLERS", result.getString("direction"));
        assertEquals(2, result.getIntValue("total"));
        assertEquals("caller-a", result.getJSONArray("edges").getJSONObject(0).getString("from"));
        assertTrue(result.getJSONArray("edges").getJSONObject(1).getBooleanValue("heuristic"));

        // 别名等价
        JSONObject alias = JSONObject.parseObject(
                toolbox.dispatch("query_callers", args("nodeKey", "sink")));
        assertEquals(2, alias.getIntValue("total"));
    }

    @Test
    void expandFrontier_方向限制与预算护栏_缺图诚实引导() {
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.expandFrontierTool(ADJACENCY));
        // 本邻接不提供下游方向：响亮说明，不伪装成「没有调用任何方法」
        String callees = toolbox.dispatch("expand_frontier",
                args("nodeKey", "sink", "direction", "CALLEES"));
        assertTrue(callees.startsWith("UNSUPPORTED"));
        assertTrue(callees.contains("不提供该方向"));
        assertTrue(toolbox.dispatch("expand_frontier",
                args("nodeKey", "sink", "direction", "NEIGHBORS"))
                .startsWith("UNSUPPORTED: direction=NEIGHBORS"));
        assertTrue(toolbox.dispatch("expand_frontier", Collections.<String, Object>emptyMap())
                .startsWith("BAD_REQUEST"));

        JSONObject limited = JSONObject.parseObject(toolbox.dispatch("expand_frontier",
                args("nodeKey", "sink", "limit", "1")));
        assertEquals(1, limited.getJSONArray("edges").size());
        assertTrue(limited.getBooleanValue("truncated"));

        // 图缺席：GRAPH_UNAVAILABLE 引导语而非静默
        AgentToolbox noGraph = new AgentToolbox().register(GraphTools.expandFrontierTool(null));
        assertTrue(noGraph.dispatch("expand_frontier",
                args("nodeKey", "x")).startsWith("GRAPH_UNAVAILABLE"));
    }

    // ------------------------------------------------------------------
    // proposed_edges 解析 + 断点前沿注入段
    // ------------------------------------------------------------------

    @Test
    void 解析器_proposedEdges带证据解析_缺fromTo跳过() {
        String answer = "{\"chains\":[],\"proposed_edges\":["
                + "{\"from\":\"com.foo.A#a\",\"to\":\"com.foo.B#b\",\"kind\":\"ROUTE_BINDING\","
                + "\"file\":\"src/routes.java\",\"lineStart\":2,\"lineEnd\":2,"
                + "\"snippet\":\"@GetMapping(\\\"/api/order\\\")\"},"
                + "{\"kind\":\"STATIC_CALL\",\"file\":\"x.java\"}]}";
        ChainContractAnswer parsed = ChainContractAnswerParser.parse(answer);
        assertEquals(1, parsed.getProposedEdges().size());
        ChainContractAnswer.EdgeProposalItem item = parsed.getProposedEdges().get(0);
        assertEquals("com.foo.A#a", item.getFrom());
        assertEquals("ROUTE_BINDING", item.getKind());
        assertEquals(Integer.valueOf(2), item.getLineStart());
        // 无 proposed_edges 字段的回答不受影响
        assertTrue(ChainContractAnswerParser.parse("{\"chains\":[]}").getProposedEdges().isEmpty());
    }

    private static AuditChain chain(EntryPointType entryType) {
        MethodRef entry = MethodRef.builder().method("com.foo.A#a").build();
        MethodRef sink = MethodRef.builder().method("com.foo.S#s").build();
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(sink, Arrays.asList(entry, sink)))
                .sink(sink)
                .edges(Collections.singletonList(AuditChainEdge.builder()
                        .from(entry).to(sink).kind(ChainEdgeKind.STATIC_CALL)
                        .origin(EdgeOrigin.SAST_SEEDED).build()))
                .entry(EntryPoint.builder().type(entryType).ref("/api/x").build())
                .source(ChainSource.SAST)
                .build();
    }

    @Test
    void 断点前沿段_仅UNKNOWN_INTERNAL链_含三合法动作与截断标注() {
        AuditChain httpChain = chain(EntryPointType.HTTP_ROUTE);
        AuditChain brokenChain = chain(EntryPointType.UNKNOWN);
        AuditChain internalChain = chain(EntryPointType.INTERNAL);

        // 全入口链：不产生前沿段
        assertTrue(ChainContractPrompts.buildFrontierSection(
                Collections.singletonList(httpChain), 6).isEmpty());
        // 空输入安全
        assertTrue(ChainContractPrompts.buildFrontierSection(null, 6).isEmpty());

        String section = ChainContractPrompts.buildFrontierSection(
                Arrays.asList(httpChain, brokenChain, internalChain), 6);
        assertTrue(section.contains("待修前沿"));
        assertTrue(section.contains("expand_frontier"));
        assertTrue(section.contains("proposed_edges"));
        assertTrue(section.contains("INCONCLUSIVE"));
        assertTrue(section.contains("不得编造连接"));
        assertTrue(section.contains("<broken_frontiers count=\"2\">"));
        assertTrue(section.contains("com.foo.A#a"));
        assertFalse(section.contains("/api/x"));

        // 截断标注
        String truncated = ChainContractPrompts.buildFrontierSection(
                Arrays.asList(brokenChain, internalChain, chain(EntryPointType.UNKNOWN)), 1);
        assertTrue(truncated.contains("truncated=\"true\" total=\"3\""));
    }

    private static Map<String, Object> args(Object... keyValuePairs) {
        Map<String, Object> map = new java.util.LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < keyValuePairs.length; i += 2) {
            map.put(String.valueOf(keyValuePairs[i]), keyValuePairs[i + 1]);
        }
        return map;
    }

    // ------------------------------------------------------------------
    // TODO-121 S7：图工具契约修复——schema 透传 + 逻辑签名别名 + 引导式 BAD_REQUEST
    // ------------------------------------------------------------------

    @Test
    void graphTools_声明参数schema_不再是无参工具() {
        JSONObject expandSchema = GraphTools.expandFrontierTool(ADJACENCY).parametersSchema();
        assertNotNull(expandSchema);
        JSONObject props = expandSchema.getJSONObject("properties");
        assertNotNull(props);
        assertNotNull(props.getJSONObject("nodeKey"));
        assertNotNull(props.getJSONObject("direction"));
        assertTrue(expandSchema.getJSONArray("required").contains("nodeKey"));

        JSONObject querySchema = GraphTools.queryCallersTool(ADJACENCY).parametersSchema();
        assertNotNull(querySchema);
        assertNotNull(querySchema.getJSONObject("properties").getJSONObject("nodeKey"));

        // AgentToolbox.definitions() 必须把 schema 带给模型（TODO-113 同款契约）
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.expandFrontierTool(ADJACENCY));
        JSONObject def = toolbox.definitions().getJSONObject(0);
        JSONObject parameters = def.getJSONObject("function").getJSONObject("parameters");
        assertNotNull(parameters);
        assertTrue(parameters.getJSONArray("required").contains("nodeKey"));
    }

    @Test
    void graphTools_接受逻辑签名别名() {
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.queryCallersTool(ADJACENCY));
        // 模型此前 20 连败的场景：只有签名没有 nodeKey 字段名
        JSONObject bySignature = JSONObject.parseObject(
                toolbox.dispatch("query_callers", args("signature", "sink")));
        assertEquals(2, bySignature.getIntValue("total"));
        JSONObject byLogicalId = JSONObject.parseObject(
                toolbox.dispatch("query_callers", args("logicalId", "sink")));
        assertEquals(2, byLogicalId.getIntValue("total"));
    }

    @Test
    void graphTools_缺参提示给出格式示例() {
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.queryCallersTool(ADJACENCY));
        String bad = toolbox.dispatch("query_callers", Collections.<String, Object>emptyMap());
        assertTrue(bad.startsWith("BAD_REQUEST"));
        assertTrue(bad.contains("签名"));
    }
}
