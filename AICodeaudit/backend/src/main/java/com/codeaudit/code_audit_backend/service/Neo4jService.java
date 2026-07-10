package com.codeaudit.code_audit_backend.service;

public interface Neo4jService {
    /**
     * 执行Cypher查询语句，用于关系图查询
     * @param cypherQuery 查询语句
     * @return 查询结果
     */
    java.util.List<java.util.Map<String, Object>> executeQuery(String cypherQuery);
    
}
