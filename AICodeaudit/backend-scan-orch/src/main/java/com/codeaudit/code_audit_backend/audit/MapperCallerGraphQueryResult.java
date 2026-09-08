package com.codeaudit.code_audit_backend.audit;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class MapperCallerGraphQueryResult {

    public static final String SCHEMA_VERSION = "mapper-caller-graph/v1";

    private final Map<String, Object> sink;
    private final List<Map<String, Object>> chains;
    private final List<Map<String, Object>> directCallers;
    private final int pathCount;
    private final int callerCount;
    private final int directCallerCount;
    private final int limit;
    private final int maxDepth;
    private final boolean truncated;

    public MapperCallerGraphQueryResult(Map<String, Object> sink,
                                        List<Map<String, Object>> chains,
                                        List<Map<String, Object>> directCallers,
                                        int callerCount,
                                        int limit,
                                        int maxDepth,
                                        boolean truncated) {
        this.sink = sink == null ? Collections.<String, Object>emptyMap() : sink;
        this.chains = chains == null
                ? Collections.<Map<String, Object>>emptyList()
                : Collections.unmodifiableList(new ArrayList<Map<String, Object>>(chains));
        this.directCallers = directCallers == null
                ? Collections.<Map<String, Object>>emptyList()
                : Collections.unmodifiableList(new ArrayList<Map<String, Object>>(directCallers));
        this.pathCount = this.chains.size();
        this.callerCount = Math.max(0, callerCount);
        this.directCallerCount = this.directCallers.size();
        this.limit = Math.max(1, limit);
        this.maxDepth = Math.max(1, maxDepth);
        this.truncated = truncated;
    }

    public Map<String, Object> getSink() {
        return sink;
    }

    public List<Map<String, Object>> getChains() {
        return chains;
    }

    public List<Map<String, Object>> getDirectCallers() {
        return directCallers;
    }

    public int getPathCount() {
        return pathCount;
    }

    public int getCallerCount() {
        return callerCount;
    }

    public int getDirectCallerCount() {
        return directCallerCount;
    }

    public int getLimit() {
        return limit;
    }

    public int getMaxDepth() {
        return maxDepth;
    }

    public boolean isTruncated() {
        return truncated;
    }

    public boolean hasChains() {
        return !chains.isEmpty();
    }

    public Map<String, Object> toMap() {
        java.util.LinkedHashMap<String, Object> out = new java.util.LinkedHashMap<String, Object>();
        out.put("schemaVersion", SCHEMA_VERSION);
        out.put("sink", sink);
        out.put("chains", chains);
        out.put("directCallers", directCallers);
        out.put("pathCount", pathCount);
        out.put("callerCount", callerCount);
        out.put("directCallerCount", directCallerCount);
        out.put("limit", limit);
        out.put("maxDepth", maxDepth);
        out.put("truncated", truncated);
        return out;
    }

    public static MapperCallerGraphQueryResult merge(List<MapperCallerGraphQueryResult> results,
                                                     int limit,
                                                     int maxDepth) {
        if (results == null || results.isEmpty()) {
            return new MapperCallerGraphQueryResult(
                    Collections.<String, Object>emptyMap(),
                    Collections.<Map<String, Object>>emptyList(),
                    Collections.<Map<String, Object>>emptyList(),
                    0,
                    limit,
                    maxDepth,
                    false);
        }

        Map<String, Map<String, Object>> mergedChains = new LinkedHashMap<String, Map<String, Object>>();
        Map<String, Map<String, Object>> mergedDirectCallers = new LinkedHashMap<String, Map<String, Object>>();
        Map<String, Object> sink = Collections.<String, Object>emptyMap();
        boolean truncated = false;
        for (MapperCallerGraphQueryResult result : results) {
            if (result == null) {
                continue;
            }
            if (sink.isEmpty() && result.getSink() != null && !result.getSink().isEmpty()) {
                sink = result.getSink();
            }
            truncated = truncated || result.isTruncated();
            for (Map<String, Object> chain : result.getChains()) {
                String key = chainKey(chain);
                if (key.length() > 0) {
                    mergedChains.putIfAbsent(key, chain);
                }
            }
            for (Map<String, Object> caller : result.getDirectCallers()) {
                String key = nodeKey(caller);
                if (key.length() > 0) {
                    mergedDirectCallers.putIfAbsent(key, caller);
                }
            }
        }

        List<Map<String, Object>> chains = new ArrayList<Map<String, Object>>(mergedChains.values());
        chains.sort(new Comparator<Map<String, Object>>() {
            @Override
            public int compare(Map<String, Object> left, Map<String, Object> right) {
                int depthCompare = Integer.compare(chainDepth(right), chainDepth(left));
                if (depthCompare != 0) {
                    return depthCompare;
                }
                return chainKey(left).compareTo(chainKey(right));
            }
        });
        if (chains.size() > Math.max(1, limit)) {
            truncated = true;
            chains = new ArrayList<Map<String, Object>>(chains.subList(0, Math.max(1, limit)));
        }
        List<Map<String, Object>> directCallers = new ArrayList<Map<String, Object>>(mergedDirectCallers.values());
        if (directCallers.size() > Math.max(1, limit)) {
            directCallers = new ArrayList<Map<String, Object>>(directCallers.subList(0, Math.max(1, limit)));
        }
        int callerCount = callerCount(chains);
        return new MapperCallerGraphQueryResult(
                sink,
                chains,
                directCallers,
                callerCount,
                limit,
                maxDepth,
                truncated);
    }

    private static int chainDepth(Map<String, Object> row) {
        if (row == null) {
            return 0;
        }
        Object relObj = row.get("relationship");
        if (relObj == null) {
            return 0;
        }
        String text = String.valueOf(relObj);
        if (text.isEmpty()) {
            return 0;
        }
        return text.split("->", -1).length;
    }

    private static int callerCount(List<Map<String, Object>> chains) {
        Set<String> callers = new LinkedHashSet<String>();
        if (chains == null) {
            return 0;
        }
        for (Map<String, Object> row : chains) {
            String[] vars = relationshipVars(row);
            if (vars.length == 0) {
                continue;
            }
            Object callerObj = row.get(vars[0]);
            if (callerObj instanceof Map) {
                callers.add(nodeKey((Map<String, Object>) callerObj));
            }
        }
        return callers.size();
    }

    private static String chainKey(Map<String, Object> row) {
        if (row == null) {
            return "";
        }
        Object relObj = row.get("relationship");
        if (relObj == null) {
            return "";
        }
        String[] vars = String.valueOf(relObj).split("->");
        StringBuilder key = new StringBuilder();
        for (String var : vars) {
            Object nodeObj = row.get(var);
            if (!(nodeObj instanceof Map)) {
                continue;
            }
            if (key.length() > 0) {
                key.append("->");
            }
            key.append(nodeKey((Map<String, Object>) nodeObj));
        }
        return key.toString();
    }

    private static String[] relationshipVars(Map<String, Object> row) {
        if (row == null) {
            return new String[0];
        }
        Object relationship = row.get("relationship");
        if (relationship == null) {
            return new String[0];
        }
        String text = String.valueOf(relationship);
        if (text.isEmpty()) {
            return new String[0];
        }
        return text.split("->");
    }

    @SuppressWarnings("unchecked")
    private static String nodeKey(Map<String, Object> node) {
        if (node == null) {
            return "";
        }
        Object propsObj = node.get("properties");
        if (propsObj instanceof Map) {
            Map<String, Object> props = (Map<String, Object>) propsObj;
            Object logicalId = props.get("logicalId");
            Object id = logicalId != null ? logicalId : props.get("id");
            if (id != null) {
                return String.valueOf(id);
            }
        }
        Object id = node.get("id");
        return id != null ? String.valueOf(id) : "";
    }
}
