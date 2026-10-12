package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S4/TODO-072 深接线：∪ 图工具（expand_frontier / query_callers）——经
 * {@code AgentToolbox} 注册（AgentToolAdapter 双宿主），供审计 agent「问图」。
 * 数据源 {@link CallGraphAdjacency}（生产为 Neo4jAdjacencyProvider；v1 方向限 CALLERS，
 * CALLEES 返回明确引导语而非静默失败）。
 */
public final class GraphTools {

    /** 单次展开的默认/上限节点数（预算护栏）。 */
    public static final int DEFAULT_LIMIT = 25;
    public static final int MAX_LIMIT = 50;

    private GraphTools() {
    }

    public static AgentToolbox.Tool expandFrontierTool(CallGraphAdjacency adjacency) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "expand_frontier";
            }

            @Override
            public String description() {
                return nodeKeyDescription("展开调用图前沿：返回某方法节点的直接调用者（CALLERS 方向）。")
                        + "断链断点处用它问『谁能到达这里』。"
                        + "direction（CALLERS|CALLEES，v1 仅支持 CALLERS）、limit（默认 " + DEFAULT_LIMIT + "）。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = baseSchema();
                JSONObject direction = new JSONObject();
                direction.put("type", "string");
                JSONArray directionEnum = new JSONArray();
                directionEnum.add("CALLERS");
                directionEnum.add("CALLEES");
                direction.put("enum", directionEnum);
                direction.put("description", "展开方向，v1 仅支持 CALLERS");
                schema.getJSONObject("properties").put("direction", direction);
                addLimit(schema);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                return executeExpand(adjacency, args, true);
            }
        };
    }

    /** query_callers：expand_frontier(CALLERS) 的模型语义友好别名。 */
    public static AgentToolbox.Tool queryCallersTool(CallGraphAdjacency adjacency) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "query_callers";
            }

            @Override
            public String description() {
                return nodeKeyDescription("查询某方法的直接调用者列表（图邻接）。")
                        + "limit（默认 " + DEFAULT_LIMIT + "）。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = baseSchema();
                addLimit(schema);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                return executeExpand(adjacency, args, false);
            }
        };
    }

    /**
     * TODO-121 S7：nodeKey 契约文案——明确接受逻辑签名（模型唯一拿得到的东西），
     * 服务端负责解析到图节点（含重载合并），修掉此前「缺 nodeKey 参数」20 连败的根因。
     */
    private static String nodeKeyDescription(String head) {
        return head + "参数 nodeKey：方法逻辑签名，优先从调用栈「签名:」行原样复制"
                + "（如 com.ruoyi.common.utils.http.HttpUtils.sendGet(Ljava/lang/String;Ljava/lang/String;)），"
                + "也可传类 FQN.方法名（不带参数描述符，服务端按重载合并）。";
    }

    private static JSONObject baseSchema() {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        JSONObject properties = new JSONObject();
        JSONObject nodeKey = new JSONObject();
        nodeKey.put("type", "string");
        nodeKey.put("description", "方法逻辑签名（从调用栈「签名:」行原样复制）或 类FQN.方法名；"
                + "服务端自动解析到图节点并合并重载");
        properties.put("nodeKey", nodeKey);
        schema.put("properties", properties);
        JSONArray required = new JSONArray();
        required.add("nodeKey");
        schema.put("required", required);
        return schema;
    }

    private static void addLimit(JSONObject schema) {
        JSONObject limit = new JSONObject();
        limit.put("type", "integer");
        limit.put("minimum", 1);
        limit.put("maximum", MAX_LIMIT);
        limit.put("description", "返回上限，默认 " + DEFAULT_LIMIT);
        schema.getJSONObject("properties").put("limit", limit);
    }

    private static String executeExpand(CallGraphAdjacency adjacency, Map<String, Object> args,
                                        boolean allowDirection) {
        if (adjacency == null) {
            return "GRAPH_UNAVAILABLE: 调用图邻接不可用（Neo4j 缺席或未迁移），本轮无法问图。";
        }
        // TODO-121 S7：接受 nodeKey 及常见别名（logicalId/signature/method），修「无参工具」误判
        String nodeKey = args == null ? null : firstNonBlank(
                string(args.get("nodeKey")), string(args.get("logicalId")),
                string(args.get("signature")), string(args.get("method")));
        if (!StringUtils.hasText(nodeKey)) {
            return "BAD_REQUEST: 缺少 nodeKey 参数（传方法逻辑签名，"
                    + "优先从调用栈「签名:」行原样复制，如 com.ruoyi.Xxx.foo(Ljava/lang/String;)）。";
        }
        String direction = "CALLERS";
        if (allowDirection && StringUtils.hasText(string(args.get("direction")))) {
            direction = string(args.get("direction")).trim().toUpperCase();
        }
        if (!"CALLERS".equals(direction)) {
            return "UNSUPPORTED: direction=" + direction + " 暂不支持（v1 限 CALLERS）。";
        }
        int limit = limitOf(args);
        List<CallGraphAdjacency.CallerEdge> callers = adjacency.callersOf(nodeKey.trim());
        JSONObject result = new JSONObject(new LinkedHashMap<String, Object>());
        result.put("nodeKey", nodeKey.trim());
        result.put("direction", "CALLERS");
        result.put("total", callers == null ? 0 : callers.size());
        JSONArray edges = new JSONArray();
        int emitted = 0;
        if (callers != null) {
            for (CallGraphAdjacency.CallerEdge edge : callers) {
                if (emitted >= limit) {
                    break;
                }
                JSONObject item = new JSONObject(new LinkedHashMap<String, Object>());
                item.put("from", edge.getFromKey());
                item.put("kind", edge.getKind());
                item.put("origin", edge.getOrigin());
                item.put("heuristic", Boolean.valueOf(edge.isHeuristic()));
                edges.add(item);
                emitted++;
            }
        }
        result.put("edges", edges);
        result.put("truncated", callers != null && callers.size() > limit);
        return result.toJSONString();
    }

    private static int limitOf(Map<String, Object> args) {
        Object raw = args == null ? null : args.get("limit");
        if (raw == null) {
            return DEFAULT_LIMIT;
        }
        try {
            int limit = Integer.parseInt(String.valueOf(raw).trim());
            if (limit <= 0) {
                return DEFAULT_LIMIT;
            }
            return Math.min(limit, MAX_LIMIT);
        } catch (NumberFormatException e) {
            return DEFAULT_LIMIT;
        }
    }

    private static String string(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (StringUtils.hasText(v)) {
                return v;
            }
        }
        return null;
    }
}
