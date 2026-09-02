package com.codeaudit.code_audit_backend.neo4j.entity;

import lombok.Getter;
import lombok.Setter;
import org.springframework.data.neo4j.core.schema.GeneratedValue;
import org.springframework.data.neo4j.core.schema.Id;
import org.springframework.data.neo4j.core.schema.RelationshipProperties;
import org.springframework.data.neo4j.core.schema.TargetNode;

@RelationshipProperties
@Getter
@Setter
public class CPGNeo4jRelationship {
    @Id @GeneratedValue
    private Long id; // 生成的内部ID

    private String relationshipId; // 关系唯一ID
    private String type; // 关系类型
    private String label; // 关系标签
    private String description; // 关系描述
    private int line; // 行号

    @TargetNode
    private CPGNeo4jNode targetNode; // 目标节点

    public CPGNeo4jRelationship() {
    }

    public CPGNeo4jRelationship(String relationshipId, String type, String label, String description, int line, CPGNeo4jNode targetNode) {
        this.relationshipId = relationshipId;
        this.type = type;
        this.label = label;
        this.description = description;
        this.line = line;
        this.targetNode = targetNode;
    }
    
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CPGNeo4jRelationship that = (CPGNeo4jRelationship) o;
        return id != null && id.equals(that.id);
    }
    
    @Override
    public int hashCode() {
        return id != null ? id.hashCode() : 0;
    }
}
