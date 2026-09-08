package com.codeaudit.code_audit_backend.neo4j.entity;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import lombok.Data;
import org.springframework.data.neo4j.core.schema.Id;
import org.springframework.data.neo4j.core.schema.Node;
import org.springframework.data.neo4j.core.schema.Property;
import org.springframework.data.neo4j.core.schema.Relationship;

import java.util.HashSet;
import java.util.Set;

@Node("Method")
@Data
public class Method {
    /**
     * 图内唯一主键：{@code projectId + SEP + logicalId}，见 {@link MethodNeo4jIds}。
     */
    @Id
    private String id;

    /**
     * 与调用图生成器一致的方法逻辑键（JVM 风格签名串），用于 SAST Cypher 等按签名匹配。
     */
    @Property("logicalId")
    private String logicalId;

    @Property("name")
    private String name; // 方法名

    @Property("className")
    private String className; // 类名

    @Property("signature")
    private String signature; // 方法签名

    @Property("projectId")
    private Long projectId; // 项目ID，用于区分不同项目

    @Property("language")
    private String language;

    @Property("file")
    private String file;

    @Property("startLine")
    private Integer startLine;

    @Property("endLine")
    private Integer endLine;

    @Property("packageName")
    private String packageName;

    @Property("receiverType")
    private String receiverType;

    @Property("modulePath")
    private String modulePath;

    @Property("graphBuildId")
    private String graphBuildId; // 调用图构建版本，用于全量重建后的旧图清理

    @Property("pendingGraphBuildId")
    private String pendingGraphBuildId; // 尚未 promote 的调用图构建版本

    @Property("pendingGraphBuildNew")
    private Boolean pendingGraphBuildNew; // 节点是否由 pending 构建新建

    @Relationship(type = "CALLS", direction = Relationship.Direction.OUTGOING)
    public Set<Method> calledMethods = new HashSet<>();

    public Method() {
    }

    /**
     * @param logicalId 方法逻辑键（原 {@code id} 语义），如 {@code com.example.Class.method()V}
     */
    public Method(String logicalId, String name, String className, String signature, Long projectId) {
        this.logicalId = logicalId;
        this.id = MethodNeo4jIds.storageId(projectId, logicalId);
        this.name = name;
        this.className = className;
        this.signature = signature;
        this.projectId = projectId;
    }
}
