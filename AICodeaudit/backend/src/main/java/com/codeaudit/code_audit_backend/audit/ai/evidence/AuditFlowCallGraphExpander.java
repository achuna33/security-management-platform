package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import java.util.*;

public final class AuditFlowCallGraphExpander {
    public static final String VERSION = "snapshot-flow-call-expansion/2.1";
    private static final int MAX_DEPTH = 6;
    private static final int MAX_TARGETS_PER_ENTRY = 64;
    private static final int MAX_ASSOCIATIONS = 20000;

    private AuditFlowCallGraphExpander() { }

    static final class Expansion {
        final Map<String, List<Target>> targets = new TreeMap<String, List<Target>>();
        final Set<String> debts = new TreeSet<String>();
        private int omittedDebts;

        void debt(String reason) {
            if (debts.contains(reason)) return;
            if (debts.size() < 499) debts.add(reason);
            else omittedDebts++;
        }

        void finish() {
            if (omittedDebts > 0) debts.add("FLOW_GRAPH_DEBT_LIMIT:" + omittedDebts);
        }
    }

    static final class Target {
        final EntryRecord location;
        final List<Map<String, Object>> callPath;

        Target(EntryRecord location, List<Map<String, Object>> callPath) {
            this.location = location; this.callPath = callPath;
        }
    }

    private static final class Node {
        final String key;
        final EntryRecord location;
        final int endLine;

        Node(String key, EntryRecord location, int endLine) {
            this.key = key; this.location = location; this.endLine = endLine;
        }
    }

    private static final class Visit {
        final Node node;
        final List<Map<String, Object>> path;

        Visit(Node node, List<Map<String, Object>> path) { this.node = node; this.path = path; }
    }

    static Expansion expand(AuditRunContext context, Map<String, Object> facts, List<EntryVariant> entries) {
        Expansion result = new Expansion();
        if (entries.isEmpty()) return result;
        if (facts == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)
                .equals(facts.get("_snapshotSourceBinding"))) {
            result.debt("FLOW_CALL_GRAPH_ARTIFACT_UNBOUND"); return result;
        }
        consumeWorkerDebts(facts, result);
        if (!(facts.get("nodes") instanceof List) || !(facts.get("edges") instanceof List)) {
            result.debt("FLOW_CALL_GRAPH_UNAVAILABLE"); return result;
        }
        List<?> rawNodes = (List<?>) facts.get("nodes");
        List<?> rawEdges = (List<?>) facts.get("edges");
        if (rawNodes.size() > 50000 || rawEdges.size() > 100000) {
            result.debt("FLOW_CALL_GRAPH_INPUT_LIMIT:" + rawNodes.size() + ":" + rawEdges.size()); return result;
        }
        Map<String, Node> nodes = new TreeMap<String, Node>();
        Map<String, List<Node>> byLocation = new HashMap<String, List<Node>>();
        Map<String, Node> aliases = new HashMap<String, Node>();
        Set<String> collisions = new HashSet<String>();
        for (Object value : rawNodes) {
            if (!(value instanceof Map)) { result.debt("FLOW_GRAPH_NODE_INVALID"); continue; }
            Map<?, ?> row = (Map<?, ?>) value;
            String key = text(row, "logicalId", "id");
            if (key == null) { result.debt("FLOW_GRAPH_NODE_ID_MISSING"); continue; }
            if (Boolean.TRUE.equals(row.get("synthetic")) || text(row, "syntheticReason") != null) continue;
            Map<?, ?> boundary = row.get("sourceBoundary") instanceof Map ? (Map<?, ?>) row.get("sourceBoundary")
                    : Collections.emptyMap();
            String file = text(row, "file", "filePath");
            String method = text(boundary, "methodName");
            if (method == null) method = text(row, "name", "methodName");
            if (file == null || method == null) { result.debt("FLOW_GRAPH_LOCATION_MISSING:" + key); continue; }
            EntryRecord location = new EntryRecord();
            location.setLogicalId(key); location.setFilePath(file.replace('\\', '/'));
            location.setMethodName(method); location.setClassName(text(row, "className"));
            location.setLanguage(text(row, "language")); location.setLine(number(row.get("startLine")));
            Node node = new Node(key, location, number(row.get("endLine")));
            byLocation.computeIfAbsent(location.getFilePath() + "\u0000" + location.getMethodName(),
                    ignored -> new ArrayList<Node>()).add(node);
            if (nodes.containsKey(key)) collisions.add(key);
            else nodes.put(key, node);
            for (String alias : Arrays.asList(key, text(row, "id"))) {
                if (alias == null) continue;
                if (aliases.containsKey(alias) && aliases.get(alias) != node) collisions.add(alias);
                else aliases.put(alias, node);
            }
        }
        for (String collision : collisions) result.debt("FLOW_GRAPH_ID_AMBIGUOUS:" + collision);
        Map<String, List<Map<?, ?>>> outgoing = new HashMap<String, List<Map<?, ?>>>();
        Map<Map<?, ?>, String> edgeKeys = new IdentityHashMap<Map<?, ?>, String>();
        for (Object value : rawEdges) {
            if (!(value instanceof Map)) { result.debt("FLOW_GRAPH_EDGE_INVALID"); continue; }
            Map<?, ?> edge = (Map<?, ?>) value;
            String caller = text(edge, "callerId", "callerLogicalId", "from");
            Node origin = lookup(caller, aliases, collisions);
            if (origin == null) { result.debt("FLOW_GRAPH_CALLER_UNRESOLVED:" + caller); continue; }
            edgeKeys.put(edge, AuditRunContext.digest(edge));
            outgoing.computeIfAbsent(origin.key, ignored -> new ArrayList<Map<?, ?>>()).add(edge);
        }
        for (List<Map<?, ?>> edges : outgoing.values()) edges.sort(Comparator.comparing(edgeKeys::get));
        int associations = 0;
        List<EntryVariant> ordered = new ArrayList<EntryVariant>(entries);
        ordered.sort(Comparator.comparing(EntryVariant::getEntryKey));
        for (EntryVariant entry : ordered) {
            Node root = lookup(entry.getHandlerRef(), aliases, collisions);
            if (root != null && !Objects.equals(entry.getSourceFile(), root.location.getFilePath())) {
                result.debt("FLOW_GRAPH_ENTRY_LOCATION_CONFLICT:" + entry.getEntryKey()); continue;
            }
            if (root == null && entry.getLegacyEntry() != null) {
                List<Node> matches = new ArrayList<Node>();
                for (Node candidate : byLocation.getOrDefault(entry.getSourceFile() + "\u0000"
                        + entry.getLegacyEntry().getMethodName(), Collections.emptyList())) {
                    if (collisions.contains(candidate.key) || !Objects.equals(entry.getSourceFile(), candidate.location.getFilePath())
                            || !Objects.equals(entry.getLegacyEntry().getMethodName(), candidate.location.getMethodName())) continue;
                    int start = candidate.location.getLine();
                    if (start > 0 && entry.getStartLine() >= start
                            && entry.getStartLine() <= Math.max(start, candidate.endLine)) matches.add(candidate);
                }
                if (matches.size() == 1) root = matches.get(0);
            }
            if (root == null) { result.debt("FLOW_GRAPH_ENTRY_UNRESOLVED:" + entry.getEntryKey()); continue; }
            List<Target> targets = new ArrayList<Target>(); result.targets.put(entry.getEntryKey(), targets);
            Deque<Visit> queue = new ArrayDeque<Visit>();
            queue.add(new Visit(root, Collections.emptyList()));
            Set<String> visited = new HashSet<String>(); visited.add(root.key);
            while (!queue.isEmpty()) {
                Visit current = queue.removeFirst();
                List<Map<?, ?>> edges = outgoing.getOrDefault(current.node.key, Collections.emptyList());
                if (current.path.size() >= MAX_DEPTH && !edges.isEmpty()) {
                    result.debt("FLOW_CALL_DEPTH_LIMIT:" + entry.getEntryKey()); continue;
                }
                for (Map<?, ?> edge : edges) {
                    Node target = lookup(text(edge, "calleeId", "calleeLogicalId", "to"), aliases, collisions);
                    if (target == null) {
                        result.debt("FLOW_GRAPH_TARGET_UNRESOLVED:" + entry.getEntryKey() + ":" + current.node.key); continue;
                    }
                    if (!visited.add(target.key)) {
                        result.debt("FLOW_ALTERNATE_OR_RECURSIVE_CALL_PATH:" + entry.getEntryKey()); continue;
                    }
                    if (targets.size() >= MAX_TARGETS_PER_ENTRY || associations >= MAX_ASSOCIATIONS) {
                        result.debt("FLOW_CALL_TARGET_LIMIT:" + entry.getEntryKey()); queue.clear(); break;
                    }
                    List<Map<String, Object>> path = new ArrayList<Map<String, Object>>(current.path);
                    Map<String, Object> hop = new TreeMap<String, Object>();
                    hop.put("callerRef", current.node.key); hop.put("calleeRef", target.key);
                    hop.put("file", current.node.location.getFilePath()); hop.put("line", number(edge.get("line")));
                    hop.put("resolution", "WORKER_REPORTED_CALL_NOT_EXECUTION_PROOF");
                    hop.put("dispatchType", text(edge, "dispatchType", "callType", "kind"));
                    hop.put("confidence", text(edge, "confidence")); path.add(hop);
                    targets.add(new Target(target.location, path)); associations++;
                    queue.addLast(new Visit(target, path));
                }
            }
        }
        result.finish(); return result;
    }

    private static void consumeWorkerDebts(Map<String, Object> facts, Expansion result) {
        if (!facts.containsKey("discoveryDebts") && !"java-source-call-graph/1".equals(facts.get("schemaVersion"))) return;
        if (!"COMPLETE".equals(facts.get("completeness"))) result.debt("FLOW_WORKER_GRAPH_PARTIAL");
        if (!(facts.get("discoveryDebts") instanceof List)) {
            result.debt("FLOW_WORKER_GRAPH_DEBTS_INVALID"); return;
        }
        List<?> debts = (List<?>) facts.get("discoveryDebts");
        if (debts.size() > 500) result.debt("FLOW_WORKER_GRAPH_DEBTS_LIMIT");
        for (int index = 0; index < Math.min(500, debts.size()); index++) {
            Object reason = debts.get(index);
            if (!(reason instanceof String) || ((String) reason).trim().isEmpty() || ((String) reason).length() > 1024) {
                result.debt("FLOW_WORKER_GRAPH_DEBT_INVALID"); continue;
            }
            result.debt("FLOW_WORKER_GRAPH:" + reason);
        }
    }

    private static Node lookup(String key, Map<String, Node> aliases, Set<String> collisions) {
        Node node = key == null || collisions.contains(key) ? null : aliases.get(key);
        return node != null && !collisions.contains(node.key) ? node : null;
    }

    private static String text(Map<?, ?> row, String... keys) {
        for (String key : keys) {
            Object value = row.get(key);
            if (value instanceof String && !((String) value).trim().isEmpty()) return ((String) value).trim();
        }
        return null;
    }

    private static int number(Object value) { return value instanceof Number ? Math.max(0, ((Number) value).intValue()) : 0; }
}
