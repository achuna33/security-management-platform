package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.GraphTools;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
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
 * 图工具 CALLEES 方向：此前 {@code expand_frontier(direction=CALLEES)} 一律 UNSUPPORTED、
 * 也没有按被调用者查询的入口——模型只能问「谁能到达这里」，问不了「这里往下会走到哪」。
 * 现由 {@link CallGraphAdjacency#calleesOf} 提供，并与 CALLERS 同一套引导语/预算护栏。
 */
class GraphToolsCalleesTest {

    private static final String CENTER = "com.foo.OrderService.submit(java.lang.String)";

    /** 两个方向都支持的内存邻接。 */
    private static final CallGraphAdjacency BOTH_DIRECTIONS = new CallGraphAdjacency() {
        @Override
        public List<CallerEdge> callersOf(String nodeKey) {
            return Collections.singletonList(CallerEdge.builder().fromKey("com.foo.Web.create()")
                    .kind("STATIC_CALL").origin("SAST_SEEDED").heuristic(false).build());
        }

        @Override
        public List<CalleeEdge> calleesOf(String nodeKey) {
            if (!CENTER.equals(nodeKey)) {
                return Collections.emptyList();
            }
            return new ArrayList<CalleeEdge>(Arrays.asList(
                    CalleeEdge.builder().toKey("org.foo.OrderMapper.save()")
                            .kind("STATIC_CALL").origin("SAST_SEEDED").heuristic(false).build(),
                    // 空对端键的脏边不得进入结果
                    CalleeEdge.builder().toKey("  ").kind("STATIC_CALL").origin("SAST_SEEDED").build(),
                    CalleeEdge.builder().toKey("org.foo.AuditClient.record()")
                            .kind("DYNAMIC_DISPATCH").origin("SAST_SEEDED").heuristic(true).build(),
                    null));
        }

        @Override
        public EntryInfo entryInfoOf(String nodeKey) {
            return EntryInfo.builder().entry(false).type("INTERNAL").build();
        }
    };

    @Test
    void expandFrontierSupportsTheCalleesDirection() {
        AgentToolbox toolbox = new AgentToolbox().register(GraphTools.expandFrontierTool(BOTH_DIRECTIONS));

        JSONObject result = JSONObject.parseObject(
                toolbox.dispatch("expand_frontier", args("nodeKey", CENTER, "direction", "callees")));

        assertEquals("CALLEES", result.getString("direction"), "大小写不敏感");
        assertEquals(CENTER, result.getString("nodeKey"));
        assertEquals(2, result.getIntValue("total"), "空对端键与 null 边不计数");
        JSONArray edges = result.getJSONArray("edges");
        assertEquals(2, edges.size());
        // 边自描述：nodeKey → 被调用者
        assertEquals(CENTER, edges.getJSONObject(0).getString("from"));
        assertEquals("org.foo.OrderMapper.save()", edges.getJSONObject(0).getString("to"));
        assertEquals("STATIC_CALL", edges.getJSONObject(0).getString("kind"));
        assertEquals("SAST_SEEDED", edges.getJSONObject(0).getString("origin"));
        assertFalse(edges.getJSONObject(0).getBooleanValue("heuristic"));
        assertEquals("org.foo.AuditClient.record()", edges.getJSONObject(1).getString("to"));
        assertEquals("DYNAMIC_DISPATCH", edges.getJSONObject(1).getString("kind"));
        assertTrue(edges.getJSONObject(1).getBooleanValue("heuristic"));
        assertFalse(result.getBooleanValue("truncated"));
    }

    @Test
    void callersEdgesAreSelfDescribingToo() {
        AgentToolbox toolbox = new AgentToolbox().register(GraphTools.expandFrontierTool(BOTH_DIRECTIONS));

        // 缺省方向仍是 CALLERS
        JSONObject byDefault = JSONObject.parseObject(toolbox.dispatch("expand_frontier", args("nodeKey", CENTER)));
        assertEquals("CALLERS", byDefault.getString("direction"));
        JSONObject edge = byDefault.getJSONArray("edges").getJSONObject(0);
        assertEquals("com.foo.Web.create()", edge.getString("from"));
        assertEquals(CENTER, edge.getString("to"), "调用者 → nodeKey");
    }

    @Test
    void queryCalleesAliasHasNoDirectionParameterAndIgnoresIt() {
        AgentToolbox toolbox = new AgentToolbox().register(GraphTools.queryCalleesTool(BOTH_DIRECTIONS));
        JSONObject definition = toolbox.definitions().getJSONObject(0);
        assertEquals("query_callees", definition.getJSONObject("function").getString("name"));
        JSONObject parameters = definition.getJSONObject("function").getJSONObject("parameters");
        assertNotNull(parameters.getJSONObject("properties").getJSONObject("nodeKey"));
        assertNotNull(parameters.getJSONObject("properties").getJSONObject("limit"));
        assertNull(parameters.getJSONObject("properties").getJSONObject("direction"), "方向由工具名给定");
        assertTrue(parameters.getJSONArray("required").contains("nodeKey"));

        // 别名等价（signature 别名同样可用）；参数里的 direction 不改变工具语义
        JSONObject viaSignature = JSONObject.parseObject(
                toolbox.dispatch("query_callees", args("signature", CENTER)));
        JSONObject withConflictingDirection = JSONObject.parseObject(toolbox.dispatch("query_callees",
                args("nodeKey", CENTER, "direction", "CALLERS")));
        assertEquals("CALLEES", viaSignature.getString("direction"));
        assertEquals("CALLEES", withConflictingDirection.getString("direction"));
        assertEquals(viaSignature.getJSONArray("edges").toJSONString(),
                withConflictingDirection.getJSONArray("edges").toJSONString());

        // 被调用者方向的预算护栏
        JSONObject limited = JSONObject.parseObject(toolbox.dispatch("query_callees",
                args("nodeKey", CENTER, "limit", "1")));
        assertEquals(1, limited.getJSONArray("edges").size());
        assertEquals(2, limited.getIntValue("total"));
        assertTrue(limited.getBooleanValue("truncated"));
    }

    @Test
    void emptyNeighborhoodIsReportedAsZeroEdgesNotAsUnsupported() {
        AgentToolbox toolbox = new AgentToolbox().register(GraphTools.queryCalleesTool(BOTH_DIRECTIONS));
        JSONObject result = JSONObject.parseObject(
                toolbox.dispatch("query_callees", args("nodeKey", "com.foo.Leaf.run()")));
        assertEquals(0, result.getIntValue("total"));
        assertEquals(0, result.getJSONArray("edges").size());
        assertFalse(result.getBooleanValue("truncated"));
    }

    @Test
    void adjacencyWithoutCalleeSupportGetsAnHonestUnsupportedNotice() {
        // 只实现 callersOf 的邻接：缺省 calleesOf 抛不支持 → UNSUPPORTED 引导语，
        // 不得伪装成「没有调用任何方法」的空结果
        CallGraphAdjacency callersOnly = new CallGraphAdjacency() {
            @Override
            public List<CallerEdge> callersOf(String nodeKey) {
                return new ArrayList<CallerEdge>();
            }

            @Override
            public EntryInfo entryInfoOf(String nodeKey) {
                return EntryInfo.builder().entry(false).type("INTERNAL").build();
            }
        };
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.expandFrontierTool(callersOnly))
                .register(GraphTools.queryCalleesTool(callersOnly));

        String viaDirection = toolbox.dispatch("expand_frontier", args("nodeKey", CENTER, "direction", "CALLEES"));
        assertTrue(viaDirection.startsWith("UNSUPPORTED: direction=CALLEES"));
        assertTrue(viaDirection.contains("不提供该方向"));
        assertTrue(toolbox.dispatch("query_callees", args("nodeKey", CENTER)).startsWith("UNSUPPORTED"));

        // CALLERS 不受影响
        JSONObject callers = JSONObject.parseObject(toolbox.dispatch("expand_frontier", args("nodeKey", CENTER)));
        assertEquals("CALLERS", callers.getString("direction"));
    }

    @Test
    void unknownDirectionAndMissingArgumentsAreRejected() {
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.expandFrontierTool(BOTH_DIRECTIONS))
                .register(GraphTools.queryCalleesTool(BOTH_DIRECTIONS));
        assertTrue(toolbox.dispatch("expand_frontier",
                args("nodeKey", CENTER, "direction", "SIBLINGS")).startsWith("UNSUPPORTED: direction=SIBLINGS"));
        assertTrue(toolbox.dispatch("query_callees", Collections.<String, Object>emptyMap())
                .startsWith("BAD_REQUEST"));
        // 图缺席：引导语而非静默
        assertTrue(new AgentToolbox().register(GraphTools.queryCalleesTool(null))
                .dispatch("query_callees", args("nodeKey", CENTER)).startsWith("GRAPH_UNAVAILABLE"));
    }

    @Test
    void toolboxRegistersAllThreeGraphToolsWithSchemas() {
        AgentToolbox toolbox = new AgentToolbox()
                .register(GraphTools.expandFrontierTool(BOTH_DIRECTIONS))
                .register(GraphTools.queryCallersTool(BOTH_DIRECTIONS))
                .register(GraphTools.queryCalleesTool(BOTH_DIRECTIONS));
        JSONArray definitions = toolbox.definitions();
        assertEquals(3, definitions.size());
        assertEquals("expand_frontier", definitions.getJSONObject(0).getJSONObject("function").getString("name"));
        assertEquals("query_callers", definitions.getJSONObject(1).getJSONObject("function").getString("name"));
        assertEquals("query_callees", definitions.getJSONObject(2).getJSONObject("function").getString("name"));
        for (int i = 0; i < definitions.size(); i++) {
            JSONObject parameters = definitions.getJSONObject(i).getJSONObject("function").getJSONObject("parameters");
            assertNotNull(parameters.getJSONObject("properties").getJSONObject("nodeKey"),
                    "工具 " + i + " 必须声明 nodeKey schema");
        }
        String expandDescription = definitions.getJSONObject(0).getJSONObject("function").getString("description");
        assertTrue(expandDescription.contains("CALLEES"), "expand_frontier 说明必须告知 CALLEES 可用");
        String calleesDescription = definitions.getJSONObject(2).getJSONObject("function").getString("description");
        assertTrue(calleesDescription.contains("被调用者"));
    }

    private static Map<String, Object> args(Object... keyValuePairs) {
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < keyValuePairs.length; i += 2) {
            map.put(String.valueOf(keyValuePairs[i]), keyValuePairs[i + 1]);
        }
        return map;
    }
}
