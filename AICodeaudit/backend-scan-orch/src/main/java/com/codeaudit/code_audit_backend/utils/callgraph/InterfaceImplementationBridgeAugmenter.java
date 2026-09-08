package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.neo4j.MethodLogicalIdParser;
import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 项目级后处理：为接口/抽象方法调用补全到具体实现类的 {@code CALLS} 边。
 *
 * <p>单文件解析阶段可能因类型索引未就绪、重载歧义或实现类数量上限而漏补边；
 * 在全部文件解析完成、写库前基于全局声明索引统一补桥，避免 Neo4j 遍历停在接口节点。
 */
public final class InterfaceImplementationBridgeAugmenter {

    private static final Logger log = LoggerFactory.getLogger(InterfaceImplementationBridgeAugmenter.class);

    private InterfaceImplementationBridgeAugmenter() {
    }

    public static int augment(CallGraphProjectAccumulator accumulator,
                              Map<String, String> globalIndex,
                              Long projectId) {
        return augment(accumulator, globalIndex, projectId,
                MethodCallGraphGenerator.maxImplementationEdgeTargets());
    }

    public static int augment(CallGraphProjectAccumulator accumulator,
                              Map<String, String> globalIndex,
                              Long projectId,
                              int configuredMaxTargets) {
        if (accumulator == null || accumulator.isEmpty() || globalIndex == null || globalIndex.isEmpty()
                || projectId == null) {
            return 0;
        }

        Set<String> existingEdges = new HashSet<String>();
        Map<String, Set<String>> adjacency = new HashMap<String, Set<String>>();
        Map<String, Map<String, Object>> bindingHints = new HashMap<String, Map<String, Object>>();
        Set<String> blockedDispatchMethods = new HashSet<String>();
        for (Map<String, Object> rel : accumulator.getRelationshipsList()) {
            String caller = logicalId(rel.get("callerId"));
            String callee = logicalId(rel.get("calleeId"));
            if (caller == null || callee == null) {
                continue;
            }
            existingEdges.add(edgeKey(caller, callee));
            adjacency.computeIfAbsent(caller, ignored -> new LinkedHashSet<String>()).add(callee);
            Map<String, Object> hint = extractBindingHint(rel);
            if (hint != null) {
                bindingHints.put(edgeKey(caller, callee), hint);
                if (isStrongUnresolved(hint)) {
                    blockedDispatchMethods.add(callee);
                }
            }
        }

        Set<String> knownMethods = new LinkedHashSet<String>();
        for (Map<String, Object> node : accumulator.getMethodNodesList()) {
            Object logicalId = node.get("logicalId");
            if (logicalId != null) {
                knownMethods.add(String.valueOf(logicalId));
            }
        }

        Set<String> newEdges = new LinkedHashSet<String>();
        Set<String> newMethods = new LinkedHashSet<String>();
        Map<String, Map<String, Object>> newEdgeHints = new HashMap<String, Map<String, Object>>();
        int maxTargets = configuredMaxTargets > 0
                ? configuredMaxTargets
                : MethodCallGraphGenerator.maxImplementationEdgeTargets();

        for (Map.Entry<String, Set<String>> entry : adjacency.entrySet()) {
            String caller = entry.getKey();
            for (String callee : entry.getValue()) {
                String edge = edgeKey(caller, callee);
                addBridgeTargets(globalIndex, caller, callee, bindingHints.get(edge), maxTargets,
                        existingEdges, newEdges, newMethods, newEdgeHints);
            }
        }

        for (String methodId : knownMethods) {
            MethodLogicalIdParser.ParsedMethodKey key = MethodLogicalIdParser.parse(methodId);
            if (!MethodCallGraphGenerator.isIndexedInterfaceType(globalIndex, key.getClassName())) {
                continue;
            }
            if (blockedDispatchMethods.contains(methodId)) {
                continue;
            }
            addBridgeFromDispatch(globalIndex, methodId, key, maxTargets,
                    existingEdges, newEdges, newMethods, newEdgeHints);
        }

        if (newEdges.isEmpty()) {
            return 0;
        }

        List<Map<String, Object>> methodNodes = buildMethodNodes(newMethods, projectId);
        List<Map<String, Object>> relationships = buildRelationships(newEdges, projectId, newEdgeHints);
        accumulator.merge(new CallGraphFilePayload(
                "synthetic:interface-impl-bridge",
                "synthetic.InterfaceImplementationBridge",
                methodNodes,
                relationships));

        log.info("[CallGraph] 接口实现补边完成 projectId={} newMethods={} newEdges={}",
                projectId, newMethods.size(), newEdges.size());
        return newEdges.size();
    }

    private static void addBridgeTargets(Map<String, String> globalIndex,
                                         String caller,
                                         String callee,
                                         Map<String, Object> bindingHint,
                                         int maxTargets,
                                         Set<String> existingEdges,
                                         Set<String> newEdges,
                                         Set<String> newMethods,
                                         Map<String, Map<String, Object>> newEdgeHints) {
        MethodLogicalIdParser.ParsedMethodKey calleeKey = MethodLogicalIdParser.parse(callee);
        if (!MethodCallGraphGenerator.isIndexedInterfaceType(globalIndex, calleeKey.getClassName())
                && !MethodCallGraphGenerator.isIndexedAbstractType(globalIndex, calleeKey.getClassName())) {
            return;
        }
        int argCount = countParameters(calleeKey.getSignature());
        List<String> targets = MethodCallGraphGenerator.findImplementationMethodTargets(
                globalIndex,
                calleeKey.getClassName(),
                calleeKey.getMethodName(),
                argCount,
                calleeKey.getSignature(),
                maxTargets,
                bindingBeanName(bindingHint),
                bindingStrong(bindingHint));
        for (String target : targets) {
            String implMethod = normalizeMethodId(target);
            registerEdge(caller, implMethod, bindingHint, existingEdges, newEdges, newMethods, newEdgeHints);
            registerEdge(callee, implMethod, bindingHint, existingEdges, newEdges, newMethods, newEdgeHints);
        }
    }

    private static void addBridgeFromDispatch(Map<String, String> globalIndex,
                                              String dispatchMethod,
                                              MethodLogicalIdParser.ParsedMethodKey dispatchKey,
                                              int maxTargets,
                                              Set<String> existingEdges,
                                              Set<String> newEdges,
                                              Set<String> newMethods,
                                              Map<String, Map<String, Object>> newEdgeHints) {
        int argCount = countParameters(dispatchKey.getSignature());
        List<String> targets = MethodCallGraphGenerator.findImplementationMethodTargets(
                globalIndex,
                dispatchKey.getClassName(),
                dispatchKey.getMethodName(),
                argCount,
                dispatchKey.getSignature(),
                maxTargets);
        for (String target : targets) {
            String implMethod = normalizeMethodId(target);
            registerEdge(dispatchMethod, implMethod, null, existingEdges, newEdges, newMethods, newEdgeHints);
        }
    }

    private static void registerEdge(String caller,
                                     String callee,
                                     Map<String, Object> bindingHint,
                                     Set<String> existingEdges,
                                     Set<String> newEdges,
                                     Set<String> newMethods,
                                     Map<String, Map<String, Object>> newEdgeHints) {
        if (caller == null || callee == null || caller.equals(callee)) {
            return;
        }
        String key = edgeKey(caller, callee);
        if (existingEdges.contains(key) || newEdges.contains(key)) {
            return;
        }
        newEdges.add(key);
        newMethods.add(caller);
        newMethods.add(callee);
        if (bindingHint != null && !bindingHint.isEmpty()) {
            newEdgeHints.put(key, new HashMap<String, Object>(bindingHint));
        }
    }

    private static List<Map<String, Object>> buildMethodNodes(Set<String> methodIds, Long projectId) {
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>(methodIds.size());
        for (String methodId : methodIds) {
            MethodLogicalIdParser.ParsedMethodKey key = MethodLogicalIdParser.parse(methodId);
            Map<String, Object> node = new HashMap<String, Object>();
            node.put("id", MethodNeo4jIds.storageId(projectId, methodId));
            node.put("logicalId", methodId);
            node.put("name", key.getMethodName());
            node.put("className", key.getClassName());
            node.put("signature", key.getSignature());
            node.put("projectId", projectId);
            nodes.add(node);
        }
        return nodes;
    }

    private static List<Map<String, Object>> buildRelationships(Set<String> edges,
                                                                 Long projectId,
                                                                 Map<String, Map<String, Object>> edgeHints) {
        List<Map<String, Object>> relationships = new ArrayList<Map<String, Object>>(edges.size());
        for (String edge : edges) {
            int sep = edge.indexOf('\u0000');
            if (sep <= 0) {
                continue;
            }
            String caller = edge.substring(0, sep);
            String callee = edge.substring(sep + 1);
            Map<String, Object> rel = new HashMap<String, Object>();
            rel.put("callerId", MethodNeo4jIds.storageId(projectId, caller));
            rel.put("calleeId", MethodNeo4jIds.storageId(projectId, callee));
            rel.put("sources", Collections.singletonList("SYNTHETIC"));
            rel.put("syntheticReason", "interface-implementation-bridge");
            Map<String, Object> hint = edgeHints != null ? edgeHints.get(edge) : null;
            if (hint != null) {
                rel.putAll(hint);
            }
            relationships.add(rel);
        }
        return relationships;
    }

    private static Map<String, Object> extractBindingHint(Map<String, Object> rel) {
        if (rel == null) {
            return null;
        }
        Map<String, Object> hint = new HashMap<String, Object>();
        copyIfPresent(rel, hint, "bindingBeanName");
        copyIfPresent(rel, hint, "bindingSource");
        copyIfPresent(rel, hint, "bindingStrong");
        copyIfPresent(rel, hint, "bindingResolution");
        return hint.isEmpty() ? null : hint;
    }

    private static void copyIfPresent(Map<String, Object> source,
                                      Map<String, Object> target,
                                      String key) {
        if (source.containsKey(key) && source.get(key) != null) {
            target.put(key, source.get(key));
        }
    }

    private static String bindingBeanName(Map<String, Object> hint) {
        Object value = hint != null ? hint.get("bindingBeanName") : null;
        return value != null ? String.valueOf(value) : null;
    }

    private static boolean bindingStrong(Map<String, Object> hint) {
        Object value = hint != null ? hint.get("bindingStrong") : null;
        return value instanceof Boolean && (Boolean) value;
    }

    private static boolean isStrongUnresolved(Map<String, Object> hint) {
        return bindingStrong(hint)
                && "UNRESOLVED".equals(String.valueOf(hint.get("bindingResolution")));
    }

    private static String edgeKey(String caller, String callee) {
        return caller + '\u0000' + callee;
    }

    private static String logicalId(Object storageId) {
        if (storageId == null) {
            return null;
        }
        return MethodNeo4jIds.logicalIdFromStorageId(String.valueOf(storageId));
    }

    private static String normalizeMethodId(String methodId) {
        if (methodId == null) {
            return null;
        }
        int descEnd = methodId.indexOf(')');
        if (descEnd < 0) {
            return methodId;
        }
        int returnStart = descEnd + 1;
        if (returnStart >= methodId.length()) {
            return methodId;
        }
        return methodId.substring(0, returnStart);
    }

    private static int countParameters(String signature) {
        if (signature == null || !signature.startsWith("(")) {
            return 0;
        }
        int close = signature.indexOf(')');
        if (close < 0) {
            return 0;
        }
        String params = signature.substring(1, close);
        if (params.isEmpty()) {
            return 0;
        }
        int count = 0;
        int i = 0;
        while (i < params.length()) {
            char c = params.charAt(i);
            if (c == 'L') {
                int semi = params.indexOf(';', i);
                i = semi >= 0 ? semi + 1 : params.length();
            } else if (c == '[') {
                i++;
                continue;
            } else {
                i++;
            }
            count++;
        }
        return count;
    }
}
