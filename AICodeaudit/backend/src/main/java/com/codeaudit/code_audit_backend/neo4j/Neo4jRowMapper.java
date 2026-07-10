package com.codeaudit.code_audit_backend.neo4j;

import org.neo4j.driver.types.Node;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Neo4j Driver 节点 → SAST/关系图通用 Map 结构。
 */
public final class Neo4jRowMapper {

    private Neo4jRowMapper() {
    }

    public static Map<String, Object> toMethodNodeMap(Node node) {
        Map<String, Object> nodeMap = new HashMap<String, Object>();
        nodeMap.put("id", String.valueOf(node.id()));

        List<String> labels = new ArrayList<String>();
        for (String label : node.labels()) {
            labels.add(label);
        }
        nodeMap.put("labels", labels);

        Map<String, Object> properties = new HashMap<String, Object>(node.asMap());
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
        return nodeMap;
    }
}
