package com.codeaudit.code_audit_backend.neo4j.entity;

import lombok.Getter;
import lombok.Setter;
import org.springframework.data.neo4j.core.schema.Id;
import org.springframework.data.neo4j.core.schema.Node;
import org.springframework.data.neo4j.core.schema.Property;
import org.springframework.data.neo4j.core.schema.Relationship;

import java.util.HashSet;
import java.util.Set;

@Node("CPGNode")
@Getter
@Setter
public class CPGNeo4jNode {
    @Id
    private String id; // 节点唯一ID，包含项目ID

    @Property("nodeType")
    private String nodeType; // 节点类型

    @Property("name")
    private String name; // 节点名称

    @Property("className")
    private String className; // 类名（如果适用）

    @Property("belongingMethod")
    private String belongingMethod;  // 所属在的方法

    @Property("parameters")
    private String parameters;  // 方法的参数

    @Property("signature")
    private String signature; // 方法签名（如果适用）

    @Property("typeName")
    private String typeName; // 类型名称（如果适用）

    @Property("line")
    private int line; // 行号

    @Property("body")
    private String body; // 方法体或表达式内容

    @Property("isTainted")
    private boolean isTainted; // 是否是污点

    @Property("projectId")
    private Long projectId; // 项目ID

    @Property("method")
    private String method; // 方法名（如果适用）

    @Relationship(type = "CALLS", direction = Relationship.Direction.OUTGOING)
    public Set<CPGNeo4jRelationship> relationships = new HashSet<>();

    public CPGNeo4jNode() {
    }

    public CPGNeo4jNode(String id, String nodeType, String name, String className,String belongingMethod, String signature,
                       String typeName, int line, String body, boolean isTainted, Long projectId, String method,String parameters) {
        this.id = id;
        this.nodeType = nodeType;
        this.name = name;
        this.className = className;
        this.signature = signature;
        this.typeName = typeName;
        this.line = line;
        this.body = body;
        this.isTainted = isTainted;
        this.projectId = projectId;
        this.method = method;
        this.belongingMethod = belongingMethod;
        this.parameters = parameters;
    }

    public CPGNeo4jNode(String id, String nodeType, String name, String className,String belongingMethod, String signature,
                       String typeName, int line, int column, String body, boolean isTainted, 
                       String sourceType, Long projectId,String parameters) {
        this(id, nodeType, name, className,belongingMethod, signature, typeName, line, body, isTainted, projectId, null,parameters );
    }
    
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CPGNeo4jNode that = (CPGNeo4jNode) o;
        return id != null && id.equals(that.id);
    }
    
    @Override
    public int hashCode() {
        return id != null ? id.hashCode() : 0;
    }
}
