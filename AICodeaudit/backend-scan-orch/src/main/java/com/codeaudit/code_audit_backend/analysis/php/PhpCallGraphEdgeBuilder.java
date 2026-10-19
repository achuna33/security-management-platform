package com.codeaudit.code_audit_backend.analysis.php;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * M-R2a：从 PHP facts 已解析调用边构造 Neo4j CALLS 边与溢出合成节点。
 *
 * <p>扇出口径：{@code n≤20} 全展开；{@code n>20} 最多 20 条真实 Method→Method 边
 * + 1 条溢出聚合边。值流仍由 Worker 证明，本类只产结构索引。
 */
final class PhpCallGraphEdgeBuilder {

    static final int FANOUT_CAP = 20;

    static final class Result {
        final List<Map<String, Object>> extraNodes;
        final List<Map<String, Object>> edges;

        Result(List<Map<String, Object>> extraNodes, List<Map<String, Object>> edges) {
            this.extraNodes = extraNodes;
            this.edges = edges;
        }
    }

    private PhpCallGraphEdgeBuilder() {
    }

    static Result build(PhpFactsIndex index) {
        List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> extraNodes = new ArrayList<Map<String, Object>>();
        if (index == null || index.getResolvedCalls() == null) {
            return new Result(extraNodes, edges);
        }
        Map<String, String> fileByLogicalId = fileIndex(index.getCallableSymbols());
        Set<String> overflowNodeIds = new LinkedHashSet<String>();
        for (Map<String, Object> call : index.getResolvedCalls()) {
            String callerId = text(call.get("callerLogicalId"));
            String calleeId = text(call.get("calleeLogicalId"));
            if (!StringUtils.hasText(callerId) || !StringUtils.hasText(calleeId)) {
                continue;
            }
            String callType = defaultText(text(call.get("kind")), "unknown");
            String confidence = defaultText(text(call.get("confidence")), "MEDIUM");
            int line = integer(call.get("line"));
            List<String> targets = uniqueTargets(calleeId, call.get("alternateCallees"));
            int n = targets.size();
            int expandLimit = Math.min(n, FANOUT_CAP);
            for (int i = 0; i < expandLimit; i++) {
                String targetId = targets.get(i);
                boolean primary = i == 0;
                boolean polymorphic = !primary;
                edges.add(buildEdge(callerId, targetId, callType, line,
                        primary ? confidence : "MEDIUM", primary, polymorphic, false, n, null));
            }
            if (n > FANOUT_CAP) {
                List<String> overflow = new ArrayList<String>(targets.subList(FANOUT_CAP, n));
                Collections.sort(overflow);
                List<String> sample = overflow.size() <= FANOUT_CAP
                        ? overflow
                        : new ArrayList<String>(overflow.subList(0, FANOUT_CAP));
                String overflowLogicalId = overflowLogicalId(callerId, line);
                if (overflowNodeIds.add(overflowLogicalId)) {
                    extraNodes.add(buildOverflowNode(overflowLogicalId, callerId, line, n,
                            resolveCallerFile(callerId, fileByLogicalId), index.getFramework()));
                }
                edges.add(buildEdge(callerId, overflowLogicalId, callType, line, "MEDIUM",
                        false, true, true, n, sample));
            }
        }
        appendUnresolvedCallEdges(index, edges, extraNodes, fileByLogicalId);
        return new Result(extraNodes, edges);
    }

    /**
     * 未解析调用边（TODO-143：改合成节点而非丢弃，对齐 Go worker {@code <unresolved>} 图侧口径）：
     * caller 已知而 callee 未解析（动态调用/vendor 盲区/符号索引未覆盖）的调用此前在导入侧
     * 被静默丢弃——现保留为合成节点边（php:unresolved:caller#line[calleeName]），
     * 「有调用但目标未知」在图上可见可诊断。confidence=LOW 标记启发式身份。
     */
    private static void appendUnresolvedCallEdges(PhpFactsIndex index,
                                                  List<Map<String, Object>> edges,
                                                  List<Map<String, Object>> extraNodes,
                                                  Map<String, String> fileByLogicalId) {
        if (index == null || index.getAllCalls() == null) {
            return;
        }
        Set<String> unresolvedNodeIds = new LinkedHashSet<String>();
        for (Map<String, Object> call : index.getAllCalls()) {
            String callerId = text(call.get("callerLogicalId"));
            if (!StringUtils.hasText(callerId) || StringUtils.hasText(text(call.get("calleeLogicalId")))) {
                continue;
            }
            int line = integer(call.get("line"));
            String calleeName = defaultText(text(call.get("calleeName")), "unknown");
            String unresolvedLogicalId = unresolvedLogicalId(callerId, line, calleeName);
            if (unresolvedNodeIds.add(unresolvedLogicalId)) {
                extraNodes.add(buildUnresolvedNode(unresolvedLogicalId, callerId, line, calleeName,
                        resolveCallerFile(callerId, fileByLogicalId), index.getFramework()));
            }
            edges.add(buildEdge(callerId, unresolvedLogicalId,
                    defaultText(text(call.get("kind")), "unknown"), line, "LOW",
                    true, false, false, 1, null));
        }
    }

    static String unresolvedLogicalId(String callerLogicalId, int line, String calleeName) {
        return "php:unresolved:" + callerLogicalId + "#" + Math.max(0, line)
                + "[" + (calleeName == null ? "" : calleeName) + "]";
    }

    private static Map<String, Object> buildUnresolvedNode(String logicalId, String callerLogicalId,
                                                           int line, String calleeName,
                                                           String file, String framework) {
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", logicalId);
        node.put("name", "未解析调用 (" + calleeName + ")");
        node.put("className", logicalId);
        node.put("signature", logicalId);
        node.put("language", "php");
        node.put("file", file);
        node.put("synthetic", true);
        if (StringUtils.hasText(framework)) {
            node.put("framework", framework);
        }
        return node;
    }

    static String overflowLogicalId(String callerLogicalId, int line) {
        return "php:poly-overflow:" + callerLogicalId + "#" + Math.max(0, line);
    }

    private static Map<String, Object> buildOverflowNode(String logicalId, String callerLogicalId,
                                                         int line, int totalTargets, String file,
                                                         String framework) {
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", logicalId);
        node.put("name", "多态溢出 (" + (totalTargets - FANOUT_CAP) + ")");
        node.put("className", logicalId);
        node.put("signature", logicalId);
        node.put("language", "php");
        node.put("file", file);
        node.put("synthetic", true);
        if (StringUtils.hasText(framework)) {
            node.put("framework", framework);
        }
        return node;
    }

    private static Map<String, Object> buildEdge(String callerId, String calleeId, String callType,
                                                 int line, String confidence, boolean primary,
                                                 boolean polymorphic, boolean aggregated,
                                                 int targetsCount, List<String> targetsSample) {
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("callerId", callerId);
        edge.put("calleeId", calleeId);
        edge.put("callType", callType);
        edge.put("line", line);
        edge.put("confidence", confidence);
        edge.put("primary", primary);
        edge.put("targetsCount", targetsCount);
        if (polymorphic) {
            edge.put("polymorphic", true);
        }
        if (aggregated) {
            edge.put("aggregated", true);
        }
        if (targetsSample != null && !targetsSample.isEmpty()) {
            edge.put("targetsSample", new ArrayList<String>(targetsSample));
        }
        return edge;
    }

    private static List<String> uniqueTargets(String primaryCallee, Object alternates) {
        LinkedHashSet<String> targets = new LinkedHashSet<String>();
        if (StringUtils.hasText(primaryCallee)) {
            targets.add(primaryCallee);
        }
        if (alternates instanceof Iterable) {
            for (Object alt : (Iterable<?>) alternates) {
                String altId = text(alt);
                if (StringUtils.hasText(altId)) {
                    targets.add(altId);
                }
            }
        }
        return new ArrayList<String>(targets);
    }

    private static Map<String, String> fileIndex(List<Map<String, Object>> symbols) {
        Map<String, String> index = new LinkedHashMap<String, String>();
        if (symbols == null) {
            return index;
        }
        for (Map<String, Object> symbol : symbols) {
            String logicalId = text(symbol.get("logicalId"));
            String file = text(symbol.get("file"));
            if (StringUtils.hasText(logicalId) && StringUtils.hasText(file)) {
                index.put(logicalId, file);
            }
        }
        return index;
    }

    private static String resolveCallerFile(String callerLogicalId, Map<String, String> fileByLogicalId) {
        String fromSymbol = fileByLogicalId.get(callerLogicalId);
        if (StringUtils.hasText(fromSymbol)) {
            return fromSymbol;
        }
        return fileFromLogicalId(callerLogicalId);
    }

    /** {@code php:相对路径#符号} → 相对路径；解析失败返回空串。 */
    static String fileFromLogicalId(String logicalId) {
        if (!StringUtils.hasText(logicalId) || !logicalId.startsWith("php:")) {
            return "";
        }
        String rest = logicalId.substring("php:".length());
        int hash = rest.indexOf('#');
        if (hash <= 0) {
            return "";
        }
        return rest.substring(0, hash);
    }

    private static int integer(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(value));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
