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
                return "展开调用图前沿：返回某方法节点的直接调用者（CALLERS 方向）。"
                        + "断链断点处用它问『谁能到达这里』。参数：nodeKey（方法键）、"
                        + "direction（CALLERS|CALLEES，v1 仅支持 CALLERS）、limit（默认 " + DEFAULT_LIMIT + "）。";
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
                return "查询某方法的直接调用者列表（图邻接）。参数：nodeKey、limit（默认 "
                        + DEFAULT_LIMIT + "）。";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return executeExpand(adjacency, args, false);
            }
        };
    }

    private static String executeExpand(CallGraphAdjacency adjacency, Map<String, Object> args,
                                        boolean allowDirection) {
        if (adjacency == null) {
            return "GRAPH_UNAVAILABLE: 调用图邻接不可用（Neo4j 缺席或未迁移），本轮无法问图。";
        }
        String nodeKey = args == null ? null : string(args.get("nodeKey"));
        if (!StringUtils.hasText(nodeKey)) {
            return "BAD_REQUEST: 缺少 nodeKey 参数。";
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
}
