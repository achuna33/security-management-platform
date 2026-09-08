package com.codeaudit.code_audit_backend.neo4j.repository;

import com.codeaudit.code_audit_backend.neo4j.entity.CPGNeo4jNode;
import org.springframework.data.neo4j.repository.Neo4jRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface CPGNeo4jNodeRepository extends Neo4jRepository<CPGNeo4jNode, String> {
    Iterable<CPGNeo4jNode> findByProjectId(Long projectId);
    void deleteByProjectId(Long projectId);
}
