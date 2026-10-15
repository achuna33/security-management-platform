package com.codeaudit.code_audit_backend.neo4j.repository;

import com.codeaudit.code_audit_backend.neo4j.entity.CPGNeo4jNode;
import org.springframework.data.neo4j.repository.Neo4jRepository;
import org.springframework.data.neo4j.repository.query.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Map;

@Repository
public interface CPGNeo4jNodeRepository extends Neo4jRepository<CPGNeo4jNode, String> {
    Iterable<CPGNeo4jNode> findByProjectId(Long projectId);
    void deleteByProjectId(Long projectId);

    /** 全库 projectId 枚举：孤儿图对账用。 */
    @Query("MATCH (n:CPGNode) WHERE n.projectId IS NOT NULL RETURN DISTINCT n.projectId")
    List<Long> findProjectIds();

    /** 图治理盘点：按项目统计 CPG 节点数（遗留通道；返回 map 投影，SDN 多列需单值映射）。 */
    @Query("MATCH (n:CPGNode) WHERE n.projectId IS NOT NULL "
           + "WITH n.projectId AS projectId, count(n) AS cnt "
           + "RETURN {projectId: projectId, cnt: cnt}")
    List<Map<String, Object>> countNodesGroupByProject();
}
