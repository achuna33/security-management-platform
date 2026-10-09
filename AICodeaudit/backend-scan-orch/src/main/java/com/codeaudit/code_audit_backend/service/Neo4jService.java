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

    /**
     * 执行 ∪ 图幂等物化写入：语句经 MERGE-only 白名单校验（仅 MERGE + ON CREATE/MATCH SET），
     * 在写事务中运行。专供 UnionGraphEdgeWriter 等图物化通道，不可用于任意写。
     * default 抛不支持——测试桩/只读适配器无需实现，仅生产实现（Neo4jServiceImpl）提供写通道。
     * @param mergeCypher MERGE 幂等写入语句
     * @param parameters 参数绑定（可为 null）
     * @return 写事务返回的行（通常为空）
     */
    default java.util.List<java.util.Map<String, Object>> executeMergeWrite(String mergeCypher,
            java.util.Map<String, Object> parameters) {
        throw new UnsupportedOperationException("此实现不提供 ∪ 图写入通道");
    }
}
