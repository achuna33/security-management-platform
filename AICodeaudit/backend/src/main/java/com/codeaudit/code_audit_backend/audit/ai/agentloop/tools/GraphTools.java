package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S4/TODO-072 深接线：∪ 图工具（expand_frontier / query_callers / query_callees）——经
 * {@code AgentToolbox} 注册（AgentToolAdapter 双宿主），供审计 agent「问图」。
 * 数据源 {@link CallGraphAdjacency}（生产为 Neo4jAdjacencyProvider）：CALLERS 方向
 * 自 v1 起可用；CALLEES 方向经 {@link CallGraphAdjacency#calleesOf} 提供——邻接实现不提供
 * 该方向时返回明确的 UNSUPPORTED 引导语而非静默空结果（「没有调用任何方法」与
 * 「本实现不提供该方向」必须可区分）。
 */
public final class GraphTools {

    /** 单次展开的默认/上限节点数（预算护栏）。 */
    public static final int DEFAULT_LIMIT = 25;
    public static final int MAX_LIMIT = 50;

    static final String DIRECTION_CALLERS = "CALLERS";
    static final String DIRECTION_CALLEES = "CALLEES";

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
                return nodeKeyDescription("展开调用图邻域：返回某方法节点的直接调用者（CALLERS）"
                        + "或直接被调用者（CALLEES）。")
                        + "断链断点处用 CALLERS 问『谁能到达这里』；要看『这里往下会走到哪』用 CALLEES。"
                        + "direction（CALLERS|CALLEES，默认 CALLERS）、limit（默认 " + DEFAULT_LIMIT + "）。";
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
                direction.put("description", "展开方向：CALLERS（调用者，默认）或 CALLEES（被调用者）");
                schema.getJSONObject("properties").put("direction", direction);
                addLimit(schema);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                return executeExpand(adjacency, args, null);
            }
        };
    }

    /** query_callers：expand_frontier(CALLERS) 的模型语义友好别名。 */
    public static AgentToolbox.Tool queryCallersTool(CallGraphAdjacency adjacency) {
        return fixedDirectionTool(adjacency, "query_callers", DIRECTION_CALLERS);
    }

    /** query_callees：expand_frontier(CALLEES) 的模型语义友好别名。 */
    public static AgentToolbox.Tool queryCalleesTool(CallGraphAdjacency adjacency) {
        return fixedDirectionTool(adjacency, "query_callees", DIRECTION_CALLEES);
    }

    /** 固定方向的别名工具（query_callers / query_callees）：不带 direction 参数，语义由工具名给定。 */
    private static AgentToolbox.Tool fixedDirectionTool(final CallGraphAdjacency adjacency,
                                                        final String toolName, final String direction) {
        final String what = DIRECTION_CALLEES.equals(direction) ? "被调用者" : "调用者";
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return toolName;
            }

            @Override
            public String description() {
                return nodeKeyDescription("查询某方法的直接" + what + "列表（图邻接）。")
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
                return executeExpand(adjacency, args, direction);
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

    /**
     * @param fixedDirection 为 null 时方向取参数 direction（expand_frontier）；
     *                       非 null 时方向固定（query_callers / query_callees），参数里的 direction 被忽略
     */
    private static String executeExpand(CallGraphAdjacency adjacency, Map<String, Object> args,
                                        String fixedDirection) {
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
        String direction = fixedDirection != null ? fixedDirection : DIRECTION_CALLERS;
        if (fixedDirection == null && StringUtils.hasText(string(args.get("direction")))) {
            direction = string(args.get("direction")).trim().toUpperCase();
        }
        boolean callees = DIRECTION_CALLEES.equals(direction);
        if (!callees && !DIRECTION_CALLERS.equals(direction)) {
            return "UNSUPPORTED: direction=" + direction + " 暂不支持（仅 CALLERS / CALLEES）。";
        }
        int limit = limitOf(args);
        String center = nodeKey.trim();
        List<EdgePeer> peerKeys;
        try {
            peerKeys = callees ? calleeKeys(adjacency, center) : callerKeys(adjacency, center);
        } catch (UnsupportedOperationException e) {
            return "UNSUPPORTED: direction=" + direction + " 当前调用图实现不提供该方向，本轮只能问 CALLERS。";
        }
        JSONObject result = new JSONObject(new LinkedHashMap<String, Object>());
        result.put("nodeKey", center);
        result.put("direction", direction);
        result.put("total", peerKeys.size());
        JSONArray edges = new JSONArray();
        // 边自描述：CALLERS 为 调用者→nodeKey，CALLEES 为 nodeKey→被调用者（from/to 两端都给出）
        for (int i = 0; i < peerKeys.size() && i < limit; i++) {
            EdgePeer peer = peerKeys.get(i);
            JSONObject item = new JSONObject(new LinkedHashMap<String, Object>());
            item.put("from", callees ? center : peer.key);
            item.put("to", callees ? peer.key : center);
            item.put("kind", peer.kind);
            item.put("origin", peer.origin);
            item.put("heuristic", Boolean.valueOf(peer.heuristic));
            edges.add(item);
        }
        result.put("edges", edges);
        result.put("truncated", peerKeys.size() > limit);
        return result.toJSONString();
    }

    private static final class EdgePeer {
        final String key;
        final String kind;
        final String origin;
        final boolean heuristic;

        EdgePeer(String key, String kind, String origin, boolean heuristic) {
            this.key = key;
            this.kind = kind;
            this.origin = origin;
            this.heuristic = heuristic;
        }
    }

    /** CALLERS：nodeKey 的直接调用者（实现保证稳定排序；null 视为空）。 */
    private static List<EdgePeer> callerKeys(CallGraphAdjacency adjacency, String nodeKey) {
        List<CallGraphAdjacency.CallerEdge> callers = adjacency.callersOf(nodeKey);
        List<EdgePeer> peers = new ArrayList<EdgePeer>();
        if (callers != null) {
            for (CallGraphAdjacency.CallerEdge edge : callers) {
                if (edge != null && StringUtils.hasText(edge.getFromKey())) {
                    peers.add(new EdgePeer(edge.getFromKey(), edge.getKind(), edge.getOrigin(),
                            edge.isHeuristic()));
                }
            }
        }
        return peers;
    }

    /** CALLEES：nodeKey 的直接被调用者；邻接实现不提供该方向时抛 UnsupportedOperationException。 */
    private static List<EdgePeer> calleeKeys(CallGraphAdjacency adjacency, String nodeKey) {
        List<CallGraphAdjacency.CalleeEdge> callees = adjacency.calleesOf(nodeKey);
        List<EdgePeer> peers = new ArrayList<EdgePeer>();
        if (callees != null) {
            for (CallGraphAdjacency.CalleeEdge edge : callees) {
                if (edge != null && StringUtils.hasText(edge.getToKey())) {
                    peers.add(new EdgePeer(edge.getToKey(), edge.getKind(), edge.getOrigin(),
                            edge.isHeuristic()));
                }
            }
        }
        return peers;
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
