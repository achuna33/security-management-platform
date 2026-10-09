package com.codeaudit.code_audit_backend.service.impl;

import lombok.RequiredArgsConstructor;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Session;
import org.springframework.stereotype.Service;

import com.codeaudit.code_audit_backend.scan.Neo4jCancellationGuard;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.codeaudit.code_audit_backend.utils.CypherQueryValidator;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * P1-4 改进: 使用 Neo4j Driver API（asNode/asMap）解析节点属性，
 * 替代原来基于字符串 split 的脆弱解析。消除 N+1 属性查询。
 */
@Service
@RequiredArgsConstructor
public class Neo4jServiceImpl implements Neo4jService {

    private final Driver neo4jDriver;

    @Override
    public List<Map<String, Object>> executeQuery(String cypherQuery) {
        return executeQuery(cypherQuery, null);
    }

    @Override
    public List<Map<String, Object>> executeQuery(String cypherQuery, Map<String, Object> parameters) {
        Neo4jCancellationGuard.throwIfCancelled();
        CypherQueryValidator.assertReadOnly(cypherQuery);

        try (Session session = neo4jDriver.session()) {
            return session.readTransaction(tx -> {
                Neo4jCancellationGuard.throwIfCancelled();
                List<Map<String, Object>> results = new ArrayList<>();
                org.neo4j.driver.Result result = parameters == null || parameters.isEmpty()
                        ? tx.run(cypherQuery)
                        : tx.run(cypherQuery, parameters);
                while (result.hasNext()) {
                    Neo4jCancellationGuard.throwIfCancelled();
                    org.neo4j.driver.Record record = result.next();
                    results.add(toRow(record));
                }
                return results;
            });
        }
    }

    @Override
    public List<Map<String, Object>> executeMergeWrite(String mergeCypher, Map<String, Object> parameters) {
        Neo4jCancellationGuard.throwIfCancelled();
        // MERGE-only 白名单（CypherQueryValidator.assertMergeWrite）：只放行幂等物化写入，
        // 原有 executeQuery 只读护栏不受影响
        CypherQueryValidator.assertMergeWrite(mergeCypher);

        try (Session session = neo4jDriver.session()) {
            return session.writeTransaction(tx -> {
                Neo4jCancellationGuard.throwIfCancelled();
                List<Map<String, Object>> results = new ArrayList<>();
                org.neo4j.driver.Result result = parameters == null || parameters.isEmpty()
                        ? tx.run(mergeCypher)
                        : tx.run(mergeCypher, parameters);
                while (result.hasNext()) {
                    Neo4jCancellationGuard.throwIfCancelled();
                    org.neo4j.driver.Record record = result.next();
                    results.add(toRow(record));
                }
                return results;
            });
        }
    }

    /**
     * 单条记录转前端可消费的行：节点 → {id, labels, properties}，
     * 关系 → {id, type, startNodeId, endNodeId, properties}，标量原样。
     * 该形态是 Neo4jRelationGraphView / extractCallRelationshipLines 的消费契约。
     */
    private Map<String, Object> toRow(org.neo4j.driver.Record record) {
        Map<String, Object> row = new HashMap<>();
        StringBuilder relationship = new StringBuilder();

        for (String key : record.keys()) {
            org.neo4j.driver.Value value = record.get(key);

            try {
                if (value.hasType(org.neo4j.driver.internal.types.InternalTypeSystem.TYPE_SYSTEM.NODE())) {
                    // ── 节点：直接用 Driver API 提取属性，无需额外查询 ──
                    org.neo4j.driver.types.Node node = value.asNode();
                    Map<String, Object> nodeMap = new HashMap<>();
                    nodeMap.put("id", String.valueOf(node.id()));

                    // 标签
                    List<String> labels = new ArrayList<>();
                    for (String label : node.labels()) {
                        labels.add(label);
                    }
                    nodeMap.put("labels", labels);

                    // 属性：使用 asMap() 直接获取，不再做字符串解析
                    Map<String, Object> properties = new HashMap<>(node.asMap());
                    // 确保 id/name 字段存在
                    if (!properties.containsKey("id")) {
                        properties.put("id", String.valueOf(node.id()));
                    }
                    if (!properties.containsKey("name")) {
                        properties.put("name", "Method " + node.id());
                    }
                    nodeMap.put("properties", properties);
                    if (properties.containsKey("name")) {
                        nodeMap.put("name", properties.get("name"));
                    }
                    row.put(key, nodeMap);
                    relationship.append(key);

                } else if (value.hasType(org.neo4j.driver.internal.types.InternalTypeSystem.TYPE_SYSTEM.RELATIONSHIP())) {
                    org.neo4j.driver.types.Relationship rel = value.asRelationship();
                    Map<String, Object> relMap = new HashMap<>();
                    relMap.put("id", String.valueOf(rel.id()));
                    relMap.put("type", rel.type());
                    relMap.put("startNodeId", String.valueOf(rel.startNodeId()));
                    relMap.put("endNodeId", String.valueOf(rel.endNodeId()));
                    relMap.put("properties", new HashMap<>(rel.asMap()));
                    row.put(key, relMap);
                    relationship.append("->");

                } else {
                    // 标量/其他类型
                    row.put(key, value.asObject());
                }
            } catch (Exception e) {
                // 回退：直接使用字符串表示
                row.put(key, value.toString());
            }
        }
        row.put("relationship", relationship.toString());
        return row;
    }
}
