package com.codeaudit.code_audit_backend.service;

public interface Neo4jService {
    /**
     * 执行Cypher查询语句，用于关系图查询
     * @param cypherQuery 查询语句
     * @return 查询结果
     */
    java.util.List<java.util.Map<String, Object>> executeQuery(String cypherQuery);

    /**
     * 执行参数化只读 Cypher：值一律以 {@code $param} 绑定传入，
     * 杜绝把外部输入拼接进查询语句。
     * @param cypherQuery 查询语句（只读）
     * @param parameters 参数绑定（可为 null，等价于无参执行）
     * @return 查询结果（记录形态与 {@link #executeQuery(String)} 一致）
     */
    java.util.List<java.util.Map<String, Object>> executeQuery(String cypherQuery,
            java.util.Map<String, Object> parameters);
}
