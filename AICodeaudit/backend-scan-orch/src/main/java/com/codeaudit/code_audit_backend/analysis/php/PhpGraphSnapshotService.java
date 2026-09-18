package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.model.PhpGraphSnapshot;
import com.codeaudit.code_audit_backend.repository.PhpGraphSnapshotRepository;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * PHP 图快照与 graph-diff。
 *
 * <p>快照从 Neo4j 已提交状态读取，故增量扫描保存的是完整当前图，而不是
 * 本次 Worker 返回的局部 delta；这保证 fromBuild/toBuild 可直接比较。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PhpGraphSnapshotService {

    private static final int MAX_DIFF_ROWS = 5000;

    private final Neo4jService neo4jService;
    private final PhpGraphSnapshotRepository repository;
    private final ObjectMapper objectMapper;

    @Transactional
    public void capture(Long projectId, String buildId) {
        if (projectId == null || !StringUtils.hasText(buildId)) {
            return;
        }
        try {
            Map<String, Object> snapshot = readCurrentGraph(projectId);
            PhpGraphSnapshot row = repository.findByProjectIdAndBuildId(projectId, buildId)
                    .orElseGet(PhpGraphSnapshot::new);
            row.setProjectId(projectId);
            row.setBuildId(buildId);
            row.setAnalysisRunId(buildId.startsWith("php-sast:")
                    ? buildId.substring("php-sast:".length()) : buildId);
            row.setNodeCount(size(snapshot.get("nodes")));
            row.setEdgeCount(size(snapshot.get("edges")));
            row.setSnapshotJson(objectMapper.writeValueAsString(snapshot));
            repository.save(row);
            log.info("[PHP_GRAPH] snapshot captured projectId={} buildId={} nodes={} edges={}",
                    projectId, buildId, row.getNodeCount(), row.getEdgeCount());
        } catch (Exception error) {
            // 快照是 graph-diff 的辅助产物，不应让已经成功的扫描因为历史记录失败而回滚。
            log.warn("[PHP_GRAPH] snapshot capture failed projectId={} buildId={} reason={}",
                    projectId, buildId, error.getMessage());
        }
    }

    @Transactional(readOnly = true)
    public Map<String, Object> diff(Long projectId, String fromBuild, String toBuild) {
        if (projectId == null || !StringUtils.hasText(fromBuild) || !StringUtils.hasText(toBuild)) {
            throw new IllegalArgumentException("projectId、fromBuild、toBuild 均不能为空");
        }
        PhpGraphSnapshot from = repository.findByProjectIdAndBuildId(projectId, fromBuild)
                .orElseThrow(() -> new IllegalArgumentException("找不到 fromBuild 快照: " + fromBuild));
        PhpGraphSnapshot to = repository.findByProjectIdAndBuildId(projectId, toBuild)
                .orElseThrow(() -> new IllegalArgumentException("找不到 toBuild 快照: " + toBuild));
        try {
            Map<String, Object> fromGraph = objectMapper.readValue(from.getSnapshotJson(), Map.class);
            Map<String, Object> toGraph = objectMapper.readValue(to.getSnapshotJson(), Map.class);
            return buildDiff(projectId, fromBuild, toBuild, fromGraph, toGraph);
        } catch (Exception error) {
            throw new IllegalStateException("解析 PHP 图快照失败", error);
        }
    }

    private Map<String, Object> readCurrentGraph(Long projectId) {
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>();
        nodes.addAll(queryNodes(projectId,
                "MATCH (m:Method) WHERE m.projectId = $projectId "
                        + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                        + "RETURN 'Method' AS kind, coalesce(m.logicalId, m.id) AS logicalId, "
                        + "m.name AS name, m.className AS className, m.file AS file, "
                        + "m.startLine AS startLine, m.endLine AS endLine, m.language AS language"));
        nodes.addAll(queryNodes(projectId,
                "MATCH (n:PhpFile) WHERE n.projectId = $projectId "
                        + "RETURN 'PhpFile' AS kind, n.id AS logicalId, n.path AS path"));
        nodes.addAll(queryNodes(projectId,
                "MATCH (n:PhpClass) WHERE n.projectId = $projectId "
                        + "RETURN 'PhpClass' AS kind, n.id AS logicalId, n.fqcn AS fqcn, "
                        + "n.name AS name, n.file AS file, n.abstract AS isAbstract, n.interface AS isInterface"));
        nodes.addAll(queryNodes(projectId,
                "MATCH (n:PhpRoute) WHERE n.projectId = $projectId "
                        + "RETURN 'PhpRoute' AS kind, n.id AS logicalId, n.framework AS framework, "
                        + "n.httpMethod AS httpMethod, n.uri AS uri, n.action AS action, n.file AS file, n.line AS line"));
        edges.addAll(queryEdges(projectId,
                "MATCH (a:Method)-[r:CALLS]->(b:Method) "
                        + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                        + "AND coalesce(a.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(b.pendingGraphBuildNew, false) = false "
                        + "AND coalesce(r.pendingGraphBuildNew, false) = false "
                        + "RETURN coalesce(a.logicalId, a.id) AS fromId, coalesce(b.logicalId, b.id) AS toId, "
                        + "'CALLS' AS type, r.line AS line, r.callType AS callType, "
                        + "r.confidence AS confidence, r.polymorphic AS polymorphic, "
                        + "r.primary AS primary, r.targetsCount AS targetsCount, "
                        + "r.aggregated AS aggregated"));
        edges.addAll(queryEdges(projectId,
                "MATCH (a:PhpFile)-[r:CONTAINS]->(b:Method) "
                        + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                        + "RETURN a.id AS fromId, coalesce(b.logicalId, b.id) AS toId, 'CONTAINS' AS type"));
        edges.addAll(queryEdges(projectId,
                "MATCH (a:Method)-[r:DECLARED_IN]->(b:PhpClass) "
                        + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                        + "RETURN coalesce(a.logicalId, a.id) AS fromId, b.id AS toId, 'DECLARED_IN' AS type"));
        edges.addAll(queryEdges(projectId,
                "MATCH (a:PhpClass)-[r]->(b:PhpClass) "
                        + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                        + "AND type(r) IN ['EXTENDS','IMPLEMENTS','USES_TRAIT'] "
                        + "RETURN a.id AS fromId, b.id AS toId, type(r) AS type"));
        edges.addAll(queryEdges(projectId,
                "MATCH (a:PhpRoute)-[r:ROUTES_TO]->(b:Method) "
                        + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
                        + "RETURN a.id AS fromId, coalesce(b.logicalId, b.id) AS toId, 'ROUTES_TO' AS type"));
        sortRows(nodes, "key");
        sortRows(edges, "key");
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("nodes", nodes);
        result.put("edges", edges);
        return result;
    }

    private List<Map<String, Object>> queryNodes(Long projectId, String cypher) {
        List<Map<String, Object>> result = neo4jService.executeQuery(cypher,
                Collections.<String, Object>singletonMap("projectId", projectId));
        List<Map<String, Object>> normalized = new ArrayList<Map<String, Object>>();
        if (result != null) {
            for (Map<String, Object> row : result) {
                if (row == null || row.get("logicalId") == null) {
                    continue;
                }
                Map<String, Object> copy = new LinkedHashMap<String, Object>(row);
                copy.put("key", String.valueOf(row.get("kind")) + ":" + row.get("logicalId"));
                normalized.add(copy);
            }
        }
        return normalized;
    }

    private List<Map<String, Object>> queryEdges(Long projectId, String cypher) {
        List<Map<String, Object>> result = neo4jService.executeQuery(cypher,
                Collections.<String, Object>singletonMap("projectId", projectId));
        List<Map<String, Object>> normalized = new ArrayList<Map<String, Object>>();
        if (result != null) {
            for (Map<String, Object> row : result) {
                if (row == null || row.get("fromId") == null || row.get("toId") == null) {
                    continue;
                }
                Map<String, Object> copy = new LinkedHashMap<String, Object>(row);
                copy.put("key", String.valueOf(row.get("type")) + ":"
                        + row.get("fromId") + "->" + row.get("toId"));
                normalized.add(copy);
            }
        }
        return normalized;
    }

    private Map<String, Object> buildDiff(Long projectId, String fromBuild, String toBuild,
                                           Map<String, Object> fromGraph, Map<String, Object> toGraph) {
        List<Map<String, Object>> nodeChanges = compareRows(rows(fromGraph.get("nodes")), rows(toGraph.get("nodes")));
        List<Map<String, Object>> edgeChanges = compareRows(rows(fromGraph.get("edges")), rows(toGraph.get("edges")));
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("nodesAdded", countKind(nodeChanges, "ADDED"));
        summary.put("nodesDeleted", countKind(nodeChanges, "DELETED"));
        summary.put("nodesModified", countKind(nodeChanges, "MODIFIED"));
        summary.put("edgesAdded", countKind(edgeChanges, "ADDED"));
        summary.put("edgesDeleted", countKind(edgeChanges, "DELETED"));
        summary.put("edgesModified", countKind(edgeChanges, "MODIFIED"));
        summary.put("totalChanges", nodeChanges.size() + edgeChanges.size());

        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("projectId", projectId);
        result.put("fromBuild", fromBuild);
        result.put("toBuild", toBuild);
        result.put("summary", summary);
        result.put("nodeChanges", nodeChanges);
        result.put("edgeChanges", edgeChanges);
        result.put("truncated", nodeChanges.size() >= MAX_DIFF_ROWS || edgeChanges.size() >= MAX_DIFF_ROWS);
        return result;
    }

    private List<Map<String, Object>> compareRows(List<Map<String, Object>> before,
                                                  List<Map<String, Object>> after) {
        Map<String, Map<String, Object>> oldByKey = indexRows(before);
        Map<String, Map<String, Object>> newByKey = indexRows(after);
        List<String> keys = new ArrayList<String>();
        keys.addAll(oldByKey.keySet());
        for (String key : newByKey.keySet()) {
            if (!oldByKey.containsKey(key)) {
                keys.add(key);
            }
        }
        Collections.sort(keys);
        List<Map<String, Object>> changes = new ArrayList<Map<String, Object>>();
        for (String key : keys) {
            Map<String, Object> oldRow = oldByKey.get(key);
            Map<String, Object> newRow = newByKey.get(key);
            if (oldRow == null) {
                changes.add(change("ADDED", key, null, newRow));
            } else if (newRow == null) {
                changes.add(change("DELETED", key, oldRow, null));
            } else if (!withoutKey(oldRow).equals(withoutKey(newRow))) {
                changes.add(change("MODIFIED", key, oldRow, newRow));
            }
            if (changes.size() >= MAX_DIFF_ROWS) {
                break;
            }
        }
        return changes;
    }

    private static Map<String, Map<String, Object>> indexRows(List<Map<String, Object>> rows) {
        Map<String, Map<String, Object>> result = new LinkedHashMap<String, Map<String, Object>>();
        for (Map<String, Object> row : rows) {
            if (row != null && row.get("key") != null) {
                result.put(String.valueOf(row.get("key")), row);
            }
        }
        return result;
    }

    private static Map<String, Object> change(String status, String key,
                                              Map<String, Object> before, Map<String, Object> after) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("status", status);
        row.put("key", key);
        row.put("before", before);
        row.put("after", after);
        return row;
    }

    private static Map<String, Object> withoutKey(Map<String, Object> row) {
        Map<String, Object> copy = new LinkedHashMap<String, Object>(row);
        copy.remove("key");
        return copy;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Object value) {
        return value instanceof List ? (List<Map<String, Object>>) value
                : Collections.<Map<String, Object>>emptyList();
    }

    private static int countKind(List<Map<String, Object>> rows, String kind) {
        int count = 0;
        for (Map<String, Object> row : rows) {
            if (kind.equals(row.get("status"))) {
                count++;
            }
        }
        return count;
    }

    private static int size(Object value) {
        return value instanceof List ? ((List<?>) value).size() : 0;
    }

    private static void sortRows(List<Map<String, Object>> rows, final String field) {
        Collections.sort(rows, new Comparator<Map<String, Object>>() {
            @Override
            public int compare(Map<String, Object> left, Map<String, Object> right) {
                return String.valueOf(left.get(field)).compareTo(String.valueOf(right.get(field)));
            }
        });
    }
}
