package com.codeaudit.code_audit_backend.neo4j.service;

import java.util.ArrayList;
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

    private final ConcurrentHashMap<String, Map<String, Object>> nodesByStorageId =
            new ConcurrentHashMap<String, Map<String, Object>>();
    private final ConcurrentHashMap<String, Map<String, Object>> relationshipsByKey =
            new ConcurrentHashMap<String, Map<String, Object>>();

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
                nodesByStorageId.put(String.valueOf(id), node);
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
            String key = String.valueOf(callerId) + REL_KEY_SEP + String.valueOf(calleeId);
            relationshipsByKey.compute(key, (ignored, existing) -> {
                if (existing == null) {
                    return rel;
                }
                mergeRelationshipSources(existing, rel);
                return existing;
            });
        }
    }

    private static void mergeRelationshipSources(Map<String, Object> existing, Map<String, Object> incoming) {
        Set<String> sources = new LinkedHashSet<String>();
        addSources(sources, existing.get("sources"));
        addSources(sources, existing.get("source"));
        addSources(sources, incoming.get("sources"));
        addSources(sources, incoming.get("source"));
        if (!sources.isEmpty()) {
            existing.put("sources", new ArrayList<String>(sources));
        }
        mergeStringSetProperty(existing, incoming, "syntheticReason");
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
        return new ArrayList<Map<String, Object>>(nodesByStorageId.values());
    }

    public List<Map<String, Object>> getRelationshipsList() {
        return new ArrayList<Map<String, Object>>(relationshipsByKey.values());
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
