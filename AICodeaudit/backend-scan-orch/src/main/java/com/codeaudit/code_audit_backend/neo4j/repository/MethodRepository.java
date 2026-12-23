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
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false RETURN m")
    List<Method> findByProjectId(Long projectId);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false RETURN count(m) AS cnt")
    Long countMethodsByProjectId(@Param("projectId") Long projectId);
    
    // 根据项目ID删除所有方法和关系
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId DETACH DELETE m")
    void deleteByProjectId(Long projectId);

    // ---------------------------------------------------------------- 图数据治理（孤儿对账 / pending 清扫）

    /** 全库 projectId 枚举：孤儿图对账用（图里有、projects 表没有即孤儿）。 */
    @Query("MATCH (m:Method) WHERE m.projectId IS NOT NULL RETURN DISTINCT m.projectId")
    List<Long> findProjectIds();

    /** 图治理盘点：按项目统计已发布的 Method 节点数（返回 map 投影，SDN 多列需单值映射）。 */
    @Query("MATCH (m:Method) WHERE m.projectId IS NOT NULL "
           + "AND coalesce(m.pendingGraphBuildNew, false) = false "
           + "WITH m.projectId AS projectId, count(m) AS cnt "
           + "RETURN {projectId: projectId, cnt: cnt}")
    List<Map<String, Object>> countMethodsGroupByProject();

    /** 图治理盘点：按项目统计已发布的 CALLS 边数（经 caller 侧归属项目）。 */
    @Query("MATCH (a:Method)-[r:CALLS]->(b:Method) WHERE a.projectId IS NOT NULL "
           + "AND coalesce(r.pendingGraphBuildNew, false) = false "
           + "WITH a.projectId AS projectId, count(r) AS cnt "
           + "RETURN {projectId: projectId, cnt: cnt}")
    List<Map<String, Object>> countCallsGroupByProject();

    /** 存在未发布 pending 半成品的项目清单。 */
    @Query("MATCH (m:Method) WHERE m.pendingGraphBuildId IS NOT NULL RETURN DISTINCT m.projectId")
    List<Long> findProjectIdsWithPendingBuild();

    /** 项目内全部未发布的 pending 构建号（节点侧）。 */
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId AND m.pendingGraphBuildId IS NOT NULL "
           + "RETURN DISTINCT m.pendingGraphBuildId")
    List<String> findPendingGraphBuildIds(@Param("projectId") Long projectId);

    /** 项目内全部未发布的 pending 构建号（边侧防御性枚举，经端点节点归属项目）。 */
    @Query("MATCH (a:Method)-[r:CALLS]->(b:Method) "
           + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
           + "AND r.pendingGraphBuildId IS NOT NULL "
           + "RETURN DISTINCT r.pendingGraphBuildId")
    List<String> findPendingGraphBuildIdsOnRelationships(@Param("projectId") Long projectId);
    
    // 根据方法ID和项目ID查询方法（支持存储主键或旧版 logicalId + projectId）
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
           "AND (m.id = $methodId OR m.logicalId = $methodId) RETURN m")
    Method findByIdAndProjectId(String methodId, Long projectId);
    
    // methodId：存储主键；或旧数据下的 logicalId（需与 projectId 联用）
    @Query("MATCH (m:Method)-[r:`CALLS`]->(called) "
            + "WHERE m.projectId = $projectId "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "AND coalesce(called.pendingGraphBuildNew, false) = false "
            + "AND coalesce(r.pendingGraphBuildNew, false) = false "
            + "AND (m.id = $methodId OR m.logicalId = $methodId) "
            + "RETURN m, collect(called) as calledMethods")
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
           "WITH m ORDER BY m.id " +
           "MERGE (n:Method {id: m.id}) " +
           "ON CREATE SET n.name = m.name, n.className = m.className, " +
           "              n.signature = m.signature, n.projectId = m.projectId, n.logicalId = m.logicalId, " +
           "              n.language = m.language, n.file = m.file, n.startLine = m.startLine, n.endLine = m.endLine, " +
           "              n.packageName = m.packageName, n.receiverType = m.receiverType, n.modulePath = m.modulePath, " +
           "              n.synthetic = m.synthetic, " +
           "              n.graphBuildId = m.graphBuildId, " +
           "              n.pendingGraphBuildId = m.pendingGraphBuildId, " +
           "              n.pendingGraphBuildNew = CASE " +
           "                WHEN m.pendingGraphBuildId IS NULL THEN NULL ELSE true END " +
           "ON MATCH  SET n.name = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.name ELSE n.name END, " +
           "              n.className = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.className ELSE n.className END, " +
           "              n.signature = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.signature ELSE n.signature END, " +
           "              n.projectId = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.projectId ELSE n.projectId END, " +
           "              n.logicalId = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.logicalId ELSE n.logicalId END, " +
           "              n.language = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.language ELSE n.language END, " +
           "              n.file = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.file ELSE n.file END, " +
           "              n.startLine = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.startLine ELSE n.startLine END, " +
           "              n.endLine = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.endLine ELSE n.endLine END, " +
           "              n.packageName = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.packageName ELSE n.packageName END, " +
           "              n.receiverType = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.receiverType ELSE n.receiverType END, " +
           "              n.modulePath = CASE WHEN m.pendingGraphBuildId IS NULL THEN m.modulePath ELSE n.modulePath END, " +
           "              n.synthetic = CASE WHEN m.pendingGraphBuildId IS NOT NULL THEN n.synthetic ELSE coalesce(m.synthetic, n.synthetic) END, " +
           "              n.graphBuildId = coalesce(m.graphBuildId, n.graphBuildId), " +
           "              n.pendingGraphBuildId = CASE " +
           "                WHEN m.pendingGraphBuildId IS NULL THEN n.pendingGraphBuildId " +
           "                ELSE m.pendingGraphBuildId END, " +
           "              n.pendingGraphBuildNew = CASE " +
           "                WHEN m.pendingGraphBuildId IS NULL THEN n.pendingGraphBuildNew " +
           "                ELSE false END")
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
           "WITH r ORDER BY r.callerId, r.calleeId " +
           "MATCH (a:Method {id: r.callerId}) " +
           "MATCH (b:Method {id: r.calleeId}) " +
           "MERGE (a)-[rel:CALLS]->(b) " +
           "ON CREATE SET rel.sources = coalesce(r.sources, []), " +
           "              rel.line = r.line, rel.callExpr = r.callExpr, rel.dispatchType = r.dispatchType, " +
           "              rel.callType = r.callType, " +
           "              rel.polymorphic = r.polymorphic, " +
           "              rel.primary = r.primary, " +
           "              rel.targetsCount = r.targetsCount, " +
           "              rel.aggregated = r.aggregated, " +
           "              rel.targetsSample = r.targetsSample, " +
           "              rel.confidence = r.confidence, rel.argMapping = r.argMapping, " +
           "              rel.syntheticReason = r.syntheticReason, " +
           "              rel.bindingBeanName = r.bindingBeanName, " +
           "              rel.bindingSource = r.bindingSource, " +
           "              rel.bindingStrong = r.bindingStrong, " +
           "              rel.bindingResolution = r.bindingResolution, " +
           "              rel.graphBuildId = r.graphBuildId, " +
           "              rel.pendingGraphBuildId = r.pendingGraphBuildId, " +
           "              rel.pendingGraphBuildNew = CASE " +
           "                WHEN r.pendingGraphBuildId IS NULL THEN NULL ELSE true END, " +
           "              rel.pendingSources = r.sources, " +
           "              rel.pendingSyntheticReason = r.syntheticReason, " +
           "              rel.pendingBindingBeanName = r.bindingBeanName, " +
           "              rel.pendingBindingSource = r.bindingSource, " +
           "              rel.pendingBindingStrong = r.bindingStrong, " +
           "              rel.pendingBindingResolution = r.bindingResolution " +
           // 边已存在但历史批次未携带调用点行号时回填（SINK 调用点定位依赖 rel.line）
           "ON MATCH SET rel.line = coalesce(rel.line, r.line), " +
           "             rel.sources = CASE " +
           "               WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.sources " +
           "               ELSE coalesce(rel.sources, []) + " +
           "                 [s IN coalesce(r.sources, []) " +
           "                  WHERE NOT s IN coalesce(rel.sources, [])] END, " +
           "             rel.syntheticReason = CASE " +
           "               WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.syntheticReason " +
           "               WHEN r.syntheticReason IS NULL THEN rel.syntheticReason " +
           "               WHEN rel.syntheticReason IS NULL THEN r.syntheticReason " +
           "               WHEN rel.syntheticReason = r.syntheticReason THEN rel.syntheticReason " +
           "               ELSE rel.syntheticReason + ',' + r.syntheticReason END, " +
           "             rel.bindingBeanName = CASE " +
           "               WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.bindingBeanName " +
           "               WHEN r.bindingBeanName IS NULL THEN rel.bindingBeanName " +
           "               ELSE r.bindingBeanName END, " +
           "             rel.bindingSource = CASE " +
           "               WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.bindingSource " +
           "               WHEN r.bindingSource IS NULL THEN rel.bindingSource " +
           "               ELSE r.bindingSource END, " +
           "             rel.bindingStrong = CASE " +
           "               WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.bindingStrong " +
           "               WHEN r.bindingStrong IS NULL THEN rel.bindingStrong " +
           "               ELSE r.bindingStrong END, " +
           "             rel.bindingResolution = CASE " +
           "               WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.bindingResolution " +
           "               WHEN r.bindingResolution IS NULL THEN rel.bindingResolution " +
           "               ELSE r.bindingResolution END, " +
           "             rel.line = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.line ELSE coalesce(r.line, rel.line) END, " +
           "             rel.callExpr = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.callExpr ELSE coalesce(r.callExpr, rel.callExpr) END, " +
           "             rel.dispatchType = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.dispatchType ELSE coalesce(r.dispatchType, rel.dispatchType) END, " +
           "             rel.callType = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.callType ELSE coalesce(r.callType, rel.callType) END, " +
           "             rel.polymorphic = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.polymorphic ELSE coalesce(r.polymorphic, rel.polymorphic) END, " +
           "             rel.primary = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.primary ELSE coalesce(r.primary, rel.primary) END, " +
           "             rel.targetsCount = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.targetsCount ELSE coalesce(r.targetsCount, rel.targetsCount) END, " +
           "             rel.aggregated = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.aggregated ELSE coalesce(r.aggregated, rel.aggregated) END, " +
           "             rel.targetsSample = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.targetsSample ELSE coalesce(r.targetsSample, rel.targetsSample) END, " +
           "             rel.confidence = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.confidence ELSE coalesce(r.confidence, rel.confidence) END, " +
           "             rel.argMapping = CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.argMapping ELSE coalesce(r.argMapping, rel.argMapping) END, " +
           "             rel.graphBuildId = coalesce(r.graphBuildId, rel.graphBuildId), " +
           "             rel.pendingGraphBuildId = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingGraphBuildId " +
           "               ELSE r.pendingGraphBuildId END, " +
           "             rel.pendingGraphBuildNew = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingGraphBuildNew " +
           "               ELSE false END, " +
           "             rel.pendingSources = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingSources " +
           "               WHEN rel.pendingGraphBuildId = r.pendingGraphBuildId THEN " +
           "                 coalesce(rel.pendingSources, []) + " +
           "                 [s IN coalesce(r.sources, []) " +
           "                  WHERE NOT s IN coalesce(rel.pendingSources, [])] " +
           "               ELSE coalesce(r.sources, []) END, " +
           "             rel.pendingSyntheticReason = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingSyntheticReason " +
           "               WHEN rel.pendingGraphBuildId <> r.pendingGraphBuildId THEN r.syntheticReason " +
           "               WHEN r.syntheticReason IS NULL THEN rel.pendingSyntheticReason " +
           "               WHEN rel.pendingSyntheticReason IS NULL THEN r.syntheticReason " +
           "               WHEN rel.pendingSyntheticReason = r.syntheticReason THEN rel.pendingSyntheticReason " +
           "               ELSE rel.pendingSyntheticReason + ',' + r.syntheticReason END, " +
           "             rel.pendingBindingBeanName = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingBindingBeanName " +
           "               WHEN rel.pendingGraphBuildId = r.pendingGraphBuildId " +
           "                    THEN coalesce(r.bindingBeanName, rel.pendingBindingBeanName) " +
           "               ELSE r.bindingBeanName END, " +
           "             rel.pendingBindingSource = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingBindingSource " +
           "               WHEN rel.pendingGraphBuildId = r.pendingGraphBuildId " +
           "                    THEN coalesce(r.bindingSource, rel.pendingBindingSource) " +
           "               ELSE r.bindingSource END, " +
           "             rel.pendingBindingStrong = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingBindingStrong " +
           "               WHEN rel.pendingGraphBuildId = r.pendingGraphBuildId " +
           "                    THEN coalesce(r.bindingStrong, rel.pendingBindingStrong) " +
           "               ELSE r.bindingStrong END, " +
           "             rel.pendingBindingResolution = CASE " +
           "               WHEN r.pendingGraphBuildId IS NULL THEN rel.pendingBindingResolution " +
           "               WHEN rel.pendingGraphBuildId = r.pendingGraphBuildId " +
           "                    THEN coalesce(r.bindingResolution, rel.pendingBindingResolution) " +
           "               ELSE r.bindingResolution END")
    void batchMergeCallRelationships(@Param("rels") List<Map<String, Object>> rels);

    /**
     * 分批清理（大图场景）：提升本代 pending Method 节点，每批至多 batchLimit 个并
     * 返回本批数量，调用方循环直至返回值小于批上限。与回滚分批同因：单事务在
     * 数十万量级会撞 dbms.memory.transaction.total.max。
     */
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND m.pendingGraphBuildId = $graphBuildId " +
           "WITH m LIMIT $batchLimit " +
           "SET m.graphBuildId = $graphBuildId " +
           "REMOVE m.pendingGraphBuildId, m.pendingGraphBuildNew " +
           "RETURN count(m) AS updated")
    long promotePendingMethodNodesForGraphBuildBatch(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId,
            @Param("batchLimit") int batchLimit);

    /** 分批清理：提升本代 pending CALLS 边（含 pending 属性落正式位）。 */
    @Query("MATCH (a:Method)-[rel:CALLS]->(b:Method) " +
           "WHERE a.projectId = $projectId AND b.projectId = $projectId " +
           "AND rel.pendingGraphBuildId = $graphBuildId " +
           "WITH rel LIMIT $batchLimit " +
           "SET rel.graphBuildId = $graphBuildId, " +
           "    rel.sources = coalesce(rel.pendingSources, []), " +
           "    rel.syntheticReason = rel.pendingSyntheticReason, " +
           "    rel.bindingBeanName = rel.pendingBindingBeanName, " +
           "    rel.bindingSource = rel.pendingBindingSource, " +
           "    rel.bindingStrong = rel.pendingBindingStrong, " +
           "    rel.bindingResolution = rel.pendingBindingResolution " +
           "REMOVE rel.pendingGraphBuildId, rel.pendingGraphBuildNew, " +
           "       rel.pendingSources, rel.pendingSyntheticReason, " +
           "       rel.pendingBindingBeanName, rel.pendingBindingSource, " +
           "       rel.pendingBindingStrong, rel.pendingBindingResolution " +
           "RETURN count(rel) AS updated")
    long promotePendingCallRelationshipsForGraphBuildBatch(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId,
            @Param("batchLimit") int batchLimit);

    @Query("MATCH (a:Method)-[rel:CALLS]->(b:Method) " +
           "WHERE a.projectId = $projectId AND b.projectId = $projectId " +
           "AND rel.pendingGraphBuildId = $graphBuildId " +
           "AND coalesce(rel.pendingGraphBuildNew, false) = true " +
           "DELETE rel")
    void deleteNewPendingCallRelationshipsForGraphBuild(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND m.pendingGraphBuildId = $graphBuildId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = true " +
           "DETACH DELETE m")
    void deleteNewPendingMethodNodesForGraphBuild(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId);

    /**
     * 分批回滚（图治理/大图场景）：删除本代 pendingNew=true 的 CALLS 边，每批至多
     * batchLimit 条并返回本批删除数，调用方循环直至返回值小于批上限。
     * 单事务全量删除在数十万边量级会撞 dbms.memory.transaction.total.max。
     */
    @Query("MATCH (a:Method)-[rel:CALLS]->(b:Method) " +
           "WHERE a.projectId = $projectId AND b.projectId = $projectId " +
           "AND rel.pendingGraphBuildId = $graphBuildId " +
           "AND coalesce(rel.pendingGraphBuildNew, false) = true " +
           "WITH rel LIMIT $batchLimit DELETE rel RETURN count(rel) AS deleted")
    long deleteNewPendingCallRelationshipsForGraphBuildBatch(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId,
            @Param("batchLimit") int batchLimit);

    /** 分批回滚：删除本代 pendingNew=true 的 Method 节点（DETACH 连带剩余边）。 */
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND m.pendingGraphBuildId = $graphBuildId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = true " +
           "WITH m LIMIT $batchLimit DETACH DELETE m RETURN count(m) AS deleted")
    long deleteNewPendingMethodNodesForGraphBuildBatch(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId,
            @Param("batchLimit") int batchLimit);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND m.pendingGraphBuildId = $graphBuildId " +
           "REMOVE m.pendingGraphBuildId, m.pendingGraphBuildNew")
    void clearPendingMethodBuildForProject(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId);

    @Query("MATCH (a:Method)-[rel:CALLS]->(b:Method) " +
           "WHERE a.projectId = $projectId AND b.projectId = $projectId " +
           "AND rel.pendingGraphBuildId = $graphBuildId " +
           "REMOVE rel.pendingGraphBuildId, rel.pendingGraphBuildNew, " +
           "      rel.pendingSources, rel.pendingSyntheticReason, " +
           "      rel.pendingBindingBeanName, rel.pendingBindingSource, " +
           "      rel.pendingBindingStrong, rel.pendingBindingResolution")
    void clearPendingCallBuildForProject(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId);

    /** 分批清理：删除旧代 CALLS 边（graphBuildId 非本代），每批独立事务。 */
    @Query("MATCH (a:Method)-[rel:CALLS]->(b:Method) " +
           "WHERE a.projectId = $projectId AND b.projectId = $projectId " +
           "AND coalesce(rel.graphBuildId, '') <> $graphBuildId " +
           "WITH rel LIMIT $batchLimit DELETE rel RETURN count(rel) AS deleted")
    long deleteStaleCallRelationshipsForGraphBuildBatch(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId,
            @Param("batchLimit") int batchLimit);

    /** 分批清理：删除旧代 Method 节点（DETACH 连带剩余边）。 */
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.graphBuildId, '') <> $graphBuildId " +
           "WITH m LIMIT $batchLimit DETACH DELETE m RETURN count(m) AS deleted")
    long deleteStaleMethodNodesForGraphBuildBatch(
            @Param("projectId") Long projectId,
            @Param("graphBuildId") String graphBuildId,
            @Param("batchLimit") int batchLimit);

    /**
     * 查询指定项目中、指定类（及其内部类）的所有调用关系。
     * 用于调试：对比 class 文件与 java 文件解析结果是否一致。
     *
     * @param projectId 项目 ID
     * @param className 类的全限定名（前缀匹配，包含内部类）
     */
    @Query("MATCH (caller:Method)-[r:CALLS]->(callee:Method) " +
           "WHERE caller.projectId = $projectId " +
           "AND coalesce(caller.pendingGraphBuildNew, false) = false " +
           "AND coalesce(callee.pendingGraphBuildNew, false) = false " +
           "AND coalesce(r.pendingGraphBuildNew, false) = false " +
           "AND caller.className STARTS WITH $className " +
           "RETURN coalesce(caller.logicalId, caller.id) AS callerId, coalesce(callee.logicalId, callee.id) AS calleeId " +
           "ORDER BY callerId")
    List<Map<String, Object>> findCallRelationsByClassName(
            @Param("projectId") Long projectId,
            @Param("className") String className);

    /**
     * 判断项目代码是否通过 CALLS 边引用到指定包前缀下的库类（Maven 组件可达性）。
     */
    @Query("MATCH (app:Method)-[r:CALLS]->(lib:Method) " +
           "WHERE app.projectId = $projectId AND lib.projectId = $projectId " +
           "AND coalesce(app.pendingGraphBuildNew, false) = false " +
           "AND coalesce(lib.pendingGraphBuildNew, false) = false " +
           "AND coalesce(r.pendingGraphBuildNew, false) = false " +
           "AND lib.className STARTS WITH $packagePrefix " +
           "AND NOT app.className STARTS WITH $packagePrefix " +
           "RETURN count(lib) AS cnt")
    Long countReachableLibraryCalls(
            @Param("projectId") Long projectId,
            @Param("packagePrefix") String packagePrefix);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
           "AND (m.className = $className OR m.className STARTS WITH ($className + '$')) " +
           "RETURN m.id")
    List<String> findMethodIdsByClassName(
            @Param("projectId") Long projectId,
            @Param("className") String className);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
           "AND (m.className = $className OR m.className STARTS WITH ($className + '$')) " +
           "AND m.name = $methodName " +
           "RETURN m")
    List<Method> findByProjectIdAndClassNameAndMethodName(
            @Param("projectId") Long projectId,
            @Param("className") String className,
            @Param("methodName") String methodName);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
           "AND (m.className = $className OR m.className STARTS WITH ($className + '$')) " +
           "RETURN m")
    List<Method> findByProjectIdAndClassName(
            @Param("projectId") Long projectId,
            @Param("className") String className);

    /**
     * L3 链回填（worker findings 图枚举）：按文件+方法名定位 sink 方法节点。
     * PHP/Python 图的 :Method.file 为制品相对路径、name 为符号短名，与 finding 的
     * file/methodName 同源（zip 布局一致时全等命中）。
     */
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
           "AND m.file = $file AND m.name = $name " +
           "RETURN m")
    List<Method> findByProjectIdAndFileAndName(
            @Param("projectId") Long projectId,
            @Param("file") String file,
            @Param("name") String name);

    /** 同 {@link #findByProjectIdAndFileAndName} 的尾段兜底：图与 finding 的文件前缀不对齐时（zip 顶层目录差异）按路径尾段匹配。 */
    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
           "AND m.file ENDS WITH $fileTail AND m.name = $name " +
           "RETURN m LIMIT 20")
    List<Method> findByProjectIdAndFileTailAndName(
            @Param("projectId") Long projectId,
            @Param("fileTail") String fileTail,
            @Param("name") String name);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
           "AND (m.className = $simpleClassName OR m.className ENDS WITH ('.' + $simpleClassName) " +
           "OR m.className ENDS WITH ('$' + $simpleClassName)) " +
           "AND m.name = $methodName " +
           "RETURN m")
    List<Method> findByProjectIdAndSimpleClassNameAndMethodName(
            @Param("projectId") Long projectId,
            @Param("simpleClassName") String simpleClassName,
            @Param("methodName") String methodName);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId " +
           "AND coalesce(m.pendingGraphBuildNew, false) = false " +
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

    /**
     * 增量 PHP 图替换：删除指定文件声明的方法及其所有 CALLS/语义关系。
     * 调用方闭包由 Worker facts 一并回传，因此删除后可由新边重新建立。
     */
    @Query("MATCH (a:Method)-[r:CALLS]->(b:Method) "
            + "WHERE a.projectId = $projectId AND b.projectId = $projectId "
            + "AND (a.file IN $files OR b.file IN $files) DELETE r")
    void deleteCallRelationshipsByFiles(
            @Param("projectId") Long projectId,
            @Param("files") List<String> files);

    @Query("MATCH (m:Method) WHERE m.projectId = $projectId AND m.file IN $files DETACH DELETE m")
    void deleteMethodsByFiles(
            @Param("projectId") Long projectId,
            @Param("files") List<String> files);

    /**
     * Go 符号跳转候选：按方法名取图内定义（pending 过滤），供
     * GoSymbolNavigationService 做同文件/同目录/限定名/唯一性消歧。
     */
    @Query("MATCH (m:Method) "
           + "WHERE m.projectId = $projectId "
           + "AND m.language = 'go' "
           + "AND coalesce(m.pendingGraphBuildNew, false) = false "
           + "AND m.name = $name "
           + "RETURN m LIMIT 50")
    List<Method> findGoMethodCandidatesByName(
            @Param("projectId") Long projectId,
            @Param("name") String name);

    /**
     * Python 符号跳转候选：按叶子名取图内定义（pending 过滤），供
     * PythonSymbolNavigationService 做同文件 / 所在类限定 / 唯一性消歧。
     * Python 图的 :Method.name 为限定名（{@code func} / {@code Class.method} / {@code Outer.inner}），
     * 所以叶子名既匹配整串也匹配尾段。
     */
    @Query("MATCH (m:Method) "
           + "WHERE m.projectId = $projectId "
           + "AND m.language = 'python' "
           + "AND coalesce(m.pendingGraphBuildNew, false) = false "
           + "AND (m.name = $name OR m.name ENDS WITH ('.' + $name)) "
           + "RETURN m LIMIT 50")
    List<Method> findPythonMethodCandidatesByName(
            @Param("projectId") Long projectId,
            @Param("name") String name);

}
