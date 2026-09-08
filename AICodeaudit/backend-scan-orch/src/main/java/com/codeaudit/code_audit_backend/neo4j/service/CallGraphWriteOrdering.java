package com.codeaudit.code_audit_backend.neo4j.service;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Stable write ordering for Neo4j call graph batches.
 */
final class CallGraphWriteOrdering {

    private static final String RELATIONSHIP_TYPE_CALLS = "CALLS";

    private static final Comparator<Map<String, Object>> METHOD_NODE_COMPARATOR =
            new Comparator<Map<String, Object>>() {
                @Override
                public int compare(Map<String, Object> left, Map<String, Object> right) {
                    int byId = compareMapValue(left, right, "id");
                    if (byId != 0) {
                        return byId;
                    }
                    int byLogicalId = compareMapValue(left, right, "logicalId");
                    if (byLogicalId != 0) {
                        return byLogicalId;
                    }
                    int byProjectId = compareMapValue(left, right, "projectId");
                    if (byProjectId != 0) {
                        return byProjectId;
                    }
                    int byClassName = compareMapValue(left, right, "className");
                    if (byClassName != 0) {
                        return byClassName;
                    }
                    int byName = compareMapValue(left, right, "name");
                    if (byName != 0) {
                        return byName;
                    }
                    return compareMapValue(left, right, "signature");
                }
            };

    private static final Comparator<Map<String, Object>> RELATIONSHIP_COMPARATOR =
            new Comparator<Map<String, Object>>() {
                @Override
                public int compare(Map<String, Object> left, Map<String, Object> right) {
                    int byCaller = compareMapValue(left, right, "callerId");
                    if (byCaller != 0) {
                        return byCaller;
                    }
                    int byCallee = compareMapValue(left, right, "calleeId");
                    if (byCallee != 0) {
                        return byCallee;
                    }
                    int byType = relationshipType(left).compareTo(relationshipType(right));
                    if (byType != 0) {
                        return byType;
                    }
                    int bySources = compareMapValue(left, right, "sources");
                    if (bySources != 0) {
                        return bySources;
                    }
                    return compareMapValue(left, right, "syntheticReason");
                }
            };

    private CallGraphWriteOrdering() {
    }

    static List<Map<String, Object>> sortedMethodNodes(Collection<Map<String, Object>> methodNodes) {
        List<Map<String, Object>> ordered = copy(methodNodes);
        sortMethodNodes(ordered);
        return ordered;
    }

    static List<Map<String, Object>> sortedRelationships(Collection<Map<String, Object>> relationships) {
        List<Map<String, Object>> ordered = copy(relationships);
        sortRelationships(ordered);
        return ordered;
    }

    static void sortMethodNodes(List<Map<String, Object>> methodNodes) {
        if (methodNodes != null && methodNodes.size() > 1) {
            Collections.sort(methodNodes, METHOD_NODE_COMPARATOR);
        }
    }

    static void sortRelationships(List<Map<String, Object>> relationships) {
        if (relationships != null && relationships.size() > 1) {
            Collections.sort(relationships, RELATIONSHIP_COMPARATOR);
        }
    }

    private static List<Map<String, Object>> copy(Collection<Map<String, Object>> source) {
        if (source == null || source.isEmpty()) {
            return new ArrayList<Map<String, Object>>();
        }
        return new ArrayList<Map<String, Object>>(source);
    }

    private static int compareMapValue(Map<String, Object> left,
                                       Map<String, Object> right,
                                       String key) {
        return valueKey(value(left, key)).compareTo(valueKey(value(right, key)));
    }

    private static Object value(Map<String, Object> map, String key) {
        return map == null ? null : map.get(key);
    }

    private static String relationshipType(Map<String, Object> relationship) {
        Object type = value(relationship, "type");
        return type == null ? RELATIONSHIP_TYPE_CALLS : String.valueOf(type);
    }

    private static String valueKey(Object value) {
        if (value == null) {
            return "";
        }
        if (value instanceof Iterable<?>) {
            List<String> values = new ArrayList<String>();
            for (Object item : (Iterable<?>) value) {
                if (item != null) {
                    values.add(String.valueOf(item));
                }
            }
            Collections.sort(values);
            return values.toString();
        }
        return String.valueOf(value);
    }
}
