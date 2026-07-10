package com.codeaudit.code_audit_backend.neo4j.repository;

import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import org.springframework.data.neo4j.repository.Neo4jRepository;
import org.springframework.data.neo4j.repository.query.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Map;

@Repository
public interface MethodRepository extends Neo4jRepository<Method, String> {
    
    // 根据项目ID查询所有方法
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId RETURN m")
    List<Method> findByProjectId(Long projectId);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId RETURN count(m) AS cnt")
    Long countMethodsByProjectId(@Param("projectId") Long projectId);
    
    // 根据项目ID删除所有方法和关系
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId DETACH DELETE m")
    void deleteByProjectId(Long projectId);
    
    // 根据方法ID和项目ID查询方法（支持存储主键或旧版 logicalId + projectId）
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId AND (m.id = $methodId OR m.logicalId = $methodId) RETURN m")
    Method findByIdAndProjectId(String methodId, Long projectId);
    
    // methodId：存储主键；或旧数据下的 logicalId（需与 projectId 联用）
    @Query("MATCH (m:Method)-[r:`CALLS`]->(called) WHERE m.id = $methodId OR (m.projectId = $projectId AND m.logicalId = $methodId) RETURN m, collect(called) as calledMethods")
    Method findMethodWithCalledMethods(String methodId, Long projectId);

    /**
     * 批量 MERGE 方法节点（原子操作，无死锁）。
     * <p>
     * 使用 MERGE 而非 MATCH+CREATE，保证并发线程对同一节点的并发写入正确序列化，
     * 消除 SHARED READ → EXCLUSIVE WRITE 的锁升级死锁循环。
     *
     * @param methods 节点属性列表，每个 Map 包含：id / logicalId / name / className / signature / projectId / line
     */
    @Query("UNWIND $methods AS m " +
           "MERGE (n:Method {id: m.id}) " +
           "ON CREATE SET n.name = m.name, n.className = m.className, " +
           "              n.signature = m.signature, n.projectId = m.projectId, n.logicalId = m.logicalId " +
           "ON MATCH  SET n.name = m.name, n.className = m.className, " +
           "              n.signature = m.signature, n.projectId = m.projectId, n.logicalId = m.logicalId")
    void batchMergeMethodNodes(@Param("methods") List<Map<String, Object>> methods);

    /**
     * 批量 MERGE CALLS 关系（原子操作，无死锁）。
     * <p>
     * 先通过 MATCH 找到两端已存在的节点，再 MERGE 关系，避免重复创建，且不持有多余的排它锁。
     * 必须在 {@link #batchMergeMethodNodes} 之后调用，确保节点已存在。
     *
     * @param rels 关系列表，每个 Map 包含：callerId / calleeId
     */
    @Query("UNWIND $rels AS r " +
           "MATCH (a:Method {id: r.callerId}) " +
           "MATCH (b:Method {id: r.calleeId}) " +
           "MERGE (a)-[rel:CALLS]->(b) " +
           "ON CREATE SET rel.sources = coalesce(r.sources, []), " +
           "              rel.syntheticReason = r.syntheticReason " +
           "ON MATCH SET rel.sources = coalesce(rel.sources, []) + " +
           "              [s IN coalesce(r.sources, []) WHERE NOT s IN coalesce(rel.sources, [])], " +
           "             rel.syntheticReason = CASE " +
           "               WHEN r.syntheticReason IS NULL THEN rel.syntheticReason " +
           "               WHEN rel.syntheticReason IS NULL THEN r.syntheticReason " +
           "               WHEN rel.syntheticReason = r.syntheticReason THEN rel.syntheticReason " +
           "               ELSE rel.syntheticReason + ',' + r.syntheticReason END")
    void batchMergeCallRelationships(@Param("rels") List<Map<String, Object>> rels);

    /**
     * 查询指定项目中、指定类（及其内部类）的所有调用关系。
     * 用于调试：对比 class 文件与 java 文件解析结果是否一致。
     *
     * @param projectId 项目 ID
     * @param className 类的全限定名（前缀匹配，包含内部类）
     */
    @Query("MATCH (caller:Method)-[:CALLS]->(callee:Method) " +
           "WHERE caller.projectId = $projectId AND caller.className STARTS WITH $className " +
           "RETURN coalesce(caller.logicalId, caller.id) AS callerId, coalesce(callee.logicalId, callee.id) AS calleeId " +
           "ORDER BY callerId")
    List<Map<String, Object>> findCallRelationsByClassName(
            @Param("projectId") Long projectId,
            @Param("className") String className);

    /**
     * 判断项目代码是否通过 CALLS 边引用到指定包前缀下的库类（Maven 组件可达性）。
     */
    @Query("MATCH (app:Method)-[:CALLS]->(lib:Method) " +
           "WHERE app.projectId = $projectId AND lib.projectId = $projectId " +
           "AND lib.className STARTS WITH $packagePrefix " +
           "AND NOT app.className STARTS WITH $packagePrefix " +
           "RETURN count(lib) AS cnt")
    Long countReachableLibraryCalls(
            @Param("projectId") Long projectId,
            @Param("packagePrefix") String packagePrefix);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND (m.className = $className OR m.className STARTS WITH ($className + '$')) " +
           "RETURN m.id")
    List<String> findMethodIdsByClassName(
            @Param("projectId") Long projectId,
            @Param("className") String className);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND (m.className = $className OR m.className STARTS WITH ($className + '$')) " +
           "AND m.name = $methodName " +
           "RETURN m")
    List<Method> findByProjectIdAndClassNameAndMethodName(
            @Param("projectId") Long projectId,
            @Param("className") String className,
            @Param("methodName") String methodName);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND (m.className = $className OR m.className STARTS WITH ($className + '$')) " +
           "RETURN m")
    List<Method> findByProjectIdAndClassName(
            @Param("projectId") Long projectId,
            @Param("className") String className);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND (m.className = $simpleClassName OR m.className ENDS WITH ('.' + $simpleClassName) " +
           "OR m.className ENDS WITH ('$' + $simpleClassName)) " +
           "AND m.name = $methodName " +
           "RETURN m")
    List<Method> findByProjectIdAndSimpleClassNameAndMethodName(
            @Param("projectId") Long projectId,
            @Param("simpleClassName") String simpleClassName,
            @Param("methodName") String methodName);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND (m.className = $simpleClassName OR m.className ENDS WITH ('.' + $simpleClassName) " +
           "OR m.className ENDS WITH ('$' + $simpleClassName)) " +
           "RETURN m")
    List<Method> findByProjectIdAndSimpleClassName(
            @Param("projectId") Long projectId,
            @Param("simpleClassName") String simpleClassName);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND (m.className = $className OR m.className STARTS WITH ($className + '$')) " +
           "DETACH DELETE m")
    void deleteMethodsByClassName(
            @Param("projectId") Long projectId,
            @Param("className") String className);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId AND m.id IN $methodIds DETACH DELETE m")
    void deleteMethodsByIds(
            @Param("projectId") Long projectId,
            @Param("methodIds") List<String> methodIds);

}
