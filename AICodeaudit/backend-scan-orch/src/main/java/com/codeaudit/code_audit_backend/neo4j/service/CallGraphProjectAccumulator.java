package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.utils.ParseStringPool;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 项目级调用图内存聚合器（线程安全）：Phase2a 并发解析结果合并去重。
 */
public class CallGraphProjectAccumulator {

    private static final char REL_KEY_SEP = '\u0000';
    private static final Comparator<String> REL_SOURCE_COMPARATOR = new Comparator<String>() {
        @Override
        public int compare(String left, String right) {
            int byRank = sourceRank(left) - sourceRank(right);
            if (byRank != 0) {
                return byRank;
            }
            return left.compareTo(right);
        }
    };

    private final ConcurrentHashMap<String, Map<String, Object>> nodesByStorageId =
            new ConcurrentHashMap<String, Map<String, Object>>();
    private final ConcurrentHashMap<RelKey, Map<String, Object>> relationshipsByKey =
            new ConcurrentHashMap<RelKey, Map<String, Object>>();

    /**
     * 方法 id / 类名去重池：同一个方法 id 会同时出现在节点 key、若干条关系的 callerId 与
     * calleeId 上，上游各自构造成独立 String 对象。池化后这些位置共享同一实例。
     * 内容与行为不变，仅减少重复拷贝。
     */
    private final ParseStringPool stringPool = new ParseStringPool();

    public void merge(CallGraphFilePayload payload) {
        if (payload == null || payload.isEmpty()) {
            return;
        }
        for (Map<String, Object> node : payload.getMethodNodes()) {
            if (node == null) {
                continue;
            }
            Object id = node.get("id");
            if (id != null) {
                String pooledId = stringPool.dedup(String.valueOf(id));
                node.put("id", pooledId);
                Object className = node.get("className");
                if (className instanceof String) {
                    node.put("className", stringPool.dedup((String) className));
                }
                nodesByStorageId.put(pooledId, node);
            }
        }
        for (Map<String, Object> rel : payload.getRelationships()) {
            if (rel == null) {
                continue;
            }
            Object callerId = rel.get("callerId");
            Object calleeId = rel.get("calleeId");
            if (callerId == null || calleeId == null) {
                continue;
            }
            String pooledCaller = stringPool.dedup(String.valueOf(callerId));
            String pooledCallee = stringPool.dedup(String.valueOf(calleeId));
            rel.put("callerId", pooledCaller);
            rel.put("calleeId", pooledCallee);
            RelKey key = new RelKey(pooledCaller, pooledCallee);
            relationshipsByKey.compute(key, (ignored, existing) -> {
                if (existing == null) {
                    return rel;
                }
                mergeRelationshipSources(existing, rel);
                return existing;
            });
        }
    }

    /**
     * 关系去重键：直接引用已池化的两个端点字符串，避免为每条边额外拼接一个新 String。
     *
     * <p>原实现为 {@code callerId + '分隔符' + calleeId}，每条边都会分配一个约
     * (40 + 2×id长度) 字节的新字符串并长期驻留；本实现只占 24 字节（对象头 + 两个引用），
     * 且端点字符串本就已存在。去重语义与原键完全等价。
     */
    private static final class RelKey {
        private final String callerId;
        private final String calleeId;
        private final int hash;

        RelKey(String callerId, String calleeId) {
            this.callerId = callerId;
            this.calleeId = calleeId;
            // 与原 "caller + SEP + callee" 单一字符串键保持同样的「两端点共同决定」语义
            this.hash = 31 * (31 + callerId.hashCode()) + calleeId.hashCode() + REL_KEY_SEP;
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof RelKey)) {
                return false;
            }
            RelKey that = (RelKey) other;
            return this.hash == that.hash
                    && this.callerId.equals(that.callerId)
                    && this.calleeId.equals(that.calleeId);
        }

        @Override
        public int hashCode() {
            return hash;
        }
    }

    private static void mergeRelationshipSources(Map<String, Object> existing, Map<String, Object> incoming) {
        Set<String> sources = new LinkedHashSet<String>();
        addSources(sources, existing.get("sources"));
        addSources(sources, existing.get("source"));
        addSources(sources, incoming.get("sources"));
        addSources(sources, incoming.get("source"));
        if (!sources.isEmpty()) {
            existing.put("sources", canonicalSourceList(sources));
        }
        mergeStringSetProperty(existing, incoming, "syntheticReason");
        mergeScalarProperty(existing, incoming, "bindingBeanName");
        mergeScalarProperty(existing, incoming, "bindingSource");
        mergeScalarProperty(existing, incoming, "bindingStrong");
        mergeScalarProperty(existing, incoming, "bindingResolution");
    }

    private static void mergeScalarProperty(Map<String, Object> existing,
                                            Map<String, Object> incoming,
                                            String propertyName) {
        Object current = existing.get(propertyName);
        Object next = incoming.get(propertyName);
        if (current == null && next != null) {
            existing.put(propertyName, next);
        }
    }

    private static List<String> canonicalSourceList(Set<String> sources) {
        List<String> ordered = new ArrayList<String>(sources);
        Collections.sort(ordered, REL_SOURCE_COMPARATOR);
        return ordered;
    }

    private static int sourceRank(String source) {
        if (MethodCallGraphService.REL_SOURCE_SOURCE.equals(source)) {
            return 0;
        }
        if (MethodCallGraphService.REL_SOURCE_BYTECODE.equals(source)) {
            return 1;
        }
        if (MethodCallGraphService.REL_SOURCE_SYNTHETIC.equals(source)) {
            return 2;
        }
        return 3;
    }

    private static void mergeStringSetProperty(Map<String, Object> existing,
                                               Map<String, Object> incoming,
                                               String propertyName) {
        Set<String> values = new LinkedHashSet<String>();
        addSources(values, existing.get(propertyName));
        addSources(values, incoming.get(propertyName));
        if (values.isEmpty()) {
            return;
        }
        if (values.size() == 1) {
            existing.put(propertyName, values.iterator().next());
        } else {
            existing.put(propertyName, new ArrayList<String>(values));
        }
    }

    private static void addSources(Set<String> target, Object sourceValue) {
        if (sourceValue instanceof Iterable<?>) {
            for (Object item : (Iterable<?>) sourceValue) {
                if (item != null) {
                    target.add(String.valueOf(item));
                }
            }
            return;
        }
        if (sourceValue != null) {
            target.add(String.valueOf(sourceValue));
        }
    }

    public boolean isEmpty() {
        return nodesByStorageId.isEmpty() && relationshipsByKey.isEmpty();
    }

    public int getNodeCount() {
        return nodesByStorageId.size();
    }

    public int getRelationshipCount() {
        return relationshipsByKey.size();
    }

    public List<Map<String, Object>> getMethodNodesList() {
        return CallGraphWriteOrdering.sortedMethodNodes(nodesByStorageId.values());
    }

    public List<Map<String, Object>> getRelationshipsList() {
        return CallGraphWriteOrdering.sortedRelationships(relationshipsByKey.values());
    }

    /**
     * 增量写库后清理：返回 accumulator 中属于 {@code classPrefix} 及其内部类的方法 id。
     */
    public java.util.Set<String> getMethodIdsForClassPrefix(String classPrefix) {
        java.util.Set<String> ids = new java.util.HashSet<String>();
        if (classPrefix == null || classPrefix.isEmpty()) {
            return ids;
        }
        for (Map<String, Object> node : nodesByStorageId.values()) {
            if (node == null) {
                continue;
            }
            Object classNameObj = node.get("className");
            Object idObj = node.get("id");
            if (classNameObj == null || idObj == null) {
                continue;
            }
            String className = String.valueOf(classNameObj);
            if (className.equals(classPrefix) || className.startsWith(classPrefix + "$")) {
                ids.add(String.valueOf(idObj));
            }
        }
        return ids;
    }
}
