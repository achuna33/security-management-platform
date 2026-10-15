package com.codeaudit.code_audit_backend.neo4j.repository;

import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import org.springframework.data.neo4j.repository.Neo4jRepository;
import org.springframework.data.neo4j.repository.query.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Map;

/**
 * PHP 语义分层图（三期 M-G1，TODO-037）：:File / :Class / :Route 节点层与
 * CONTAINS / DECLARED_IN / EXTENDS / IMPLEMENTS / USES_TRAIT / ROUTES_TO 关系边。
 *
 * 设计纪律（对齐 MethodCallGraphService 既有约定）：
 * - 全部静态 Cypher 模板 + 参数化值（无 execute-query 透拼）；
 * - 节点 MERGE 以业务 id（php-file:/php-class:/php-route: 前缀 + projectId）幂等；
 * - graphBuildId 隔离：写新代 → cleanup 删旧代；rollback 删本代（语义层量小，
 *   不走 pending 两阶段——:Method 管道的 pending 机制服务大图并发，语义层 <5k 节点直写）；
 * - 分层铁律：语义层只承载结构事实（文件/类型/路由归属），不含值流信息。
 */
public interface PhpSemanticGraphRepository extends Neo4jRepository<Method, String> {

    // ---------------------------------------------------------------- 节点 MERGE

    @Query("UNWIND $rows AS r MERGE (n:PhpFile {id: r.id}) "
            + "ON CREATE SET n.path = r.path, n.projectId = r.projectId, n.language = 'php', "
            + "              n.graphBuildId = r.graphBuildId "
            + "ON MATCH SET n.graphBuildId = coalesce(r.graphBuildId, n.graphBuildId)")
    void mergeFiles(@Param("rows") List<Map<String, Object>> rows);

    @Query("UNWIND $rows AS r MERGE (n:PhpClass {id: r.id}) "
            + "ON CREATE SET n.fqcn = r.fqcn, n.name = r.name, n.file = r.file, "
            + "              n.projectId = r.projectId, n.language = 'php', "
            + "              n.abstract = r.isAbstract, n.interface = r.isInterface, "
            + "              n.graphBuildId = r.graphBuildId "
            + "ON MATCH SET n.graphBuildId = coalesce(r.graphBuildId, n.graphBuildId), "
            + "              n.file = CASE WHEN r.file IS NOT NULL THEN r.file ELSE n.file END")
    void mergeClasses(@Param("rows") List<Map<String, Object>> rows);

    @Query("UNWIND $rows AS r MERGE (n:PhpRoute {id: r.id}) "
            + "ON CREATE SET n.framework = r.framework, n.httpMethod = r.httpMethod, n.uri = r.uri, "
            + "              n.action = r.action, n.file = r.file, n.line = r.line, "
            + "              n.projectId = r.projectId, n.language = 'php', "
            + "              n.graphBuildId = r.graphBuildId "
            + "ON MATCH SET n.graphBuildId = coalesce(r.graphBuildId, n.graphBuildId)")
    void mergeRoutes(@Param("rows") List<Map<String, Object>> rows);

    // ---------------------------------------------------------------- 关系 MERGE（MATCH 两端已存节点，静默跳过缺失端——vendor 类不在项目内不建边）

    /** (:PhpFile)-[:CONTAINS]->(:Method) */
    @Query("UNWIND $rows AS r MATCH (f:PhpFile {id: r.fileId}) MATCH (m:Method {id: r.methodId}) "
            + "MERGE (f)-[rel:CONTAINS]->(m) "
            + "ON CREATE SET rel.graphBuildId = r.graphBuildId")
    void mergeContains(@Param("rows") List<Map<String, Object>> rows);

    /** (:Method)-[:DECLARED_IN]->(:PhpClass) */
    @Query("UNWIND $rows AS r MATCH (m:Method {id: r.methodId}) MATCH (c:PhpClass {id: r.classId}) "
            + "MERGE (m)-[rel:DECLARED_IN]->(c) "
            + "ON CREATE SET rel.graphBuildId = r.graphBuildId")
    void mergeDeclaredIn(@Param("rows") List<Map<String, Object>> rows);

    /** (:PhpClass)-[:EXTENDS]->(:PhpClass) */
    @Query("UNWIND $rows AS r MATCH (a:PhpClass {id: r.classId}) MATCH (b:PhpClass {id: r.parentId}) "
            + "MERGE (a)-[rel:EXTENDS]->(b) "
            + "ON CREATE SET rel.graphBuildId = r.graphBuildId")
    void mergeExtends(@Param("rows") List<Map<String, Object>> rows);

    /** (:PhpClass)-[:IMPLEMENTS]->(:PhpClass)（接口节点 interface=true） */
    @Query("UNWIND $rows AS r MATCH (a:PhpClass {id: r.classId}) MATCH (b:PhpClass {id: r.interfaceId}) "
            + "MERGE (a)-[rel:IMPLEMENTS]->(b) "
            + "ON CREATE SET rel.graphBuildId = r.graphBuildId")
    void mergeImplements(@Param("rows") List<Map<String, Object>> rows);

    /** (:PhpClass)-[:USES_TRAIT]->(:PhpClass) */
    @Query("UNWIND $rows AS r MATCH (a:PhpClass {id: r.classId}) MATCH (b:PhpClass {id: r.traitId}) "
            + "MERGE (a)-[rel:USES_TRAIT]->(b) "
            + "ON CREATE SET rel.graphBuildId = r.graphBuildId")
    void mergeUsesTrait(@Param("rows") List<Map<String, Object>> rows);

    /** (:PhpRoute)-[:ROUTES_TO]->(:Method)（action 解析失败的 route 静默无此边） */
    @Query("UNWIND $rows AS r MATCH (rt:PhpRoute {id: r.routeId}) MATCH (m:Method {id: r.methodId}) "
            + "MERGE (rt)-[rel:ROUTES_TO]->(m) "
            + "ON CREATE SET rel.graphBuildId = r.graphBuildId")
    void mergeRoutesTo(@Param("rows") List<Map<String, Object>> rows);

    /**
     * 增量语义层替换：按结构事实所在文件删除旧 File/Class/Route 节点。
     * DETACH DELETE 同时清理其关系，随后由新的语义行重建。
     */
    @Query("MATCH (n) WHERE (n:PhpFile OR n:PhpClass OR n:PhpRoute) "
            + "AND n.projectId = $projectId "
            + "AND ((n:PhpFile AND n.path IN $files) "
            + "OR ((n:PhpClass OR n:PhpRoute) AND n.file IN $files)) "
            + "DETACH DELETE n")
    void deleteSemanticNodesByFiles(@Param("projectId") Long projectId,
                                    @Param("files") List<String> files);

    // ---------------------------------------------------------------- 生命周期（graphBuildId 隔离）

    /** 清理旧代语义层：本代之外的 PhpFile/PhpClass/PhpRoute 及其关系（DETACH）。 */
    @Query("MATCH (n) WHERE (n:PhpFile OR n:PhpClass OR n:PhpRoute) AND n.projectId = $projectId "
            + "AND n.graphBuildId IS NOT NULL AND n.graphBuildId <> $graphBuildId "
            + "DETACH DELETE n")
    void cleanupSemanticLayer(@Param("projectId") Long projectId, @Param("graphBuildId") String graphBuildId);

    /** 失败回滚：删除本代（pending 写入）语义层。 */
    @Query("MATCH (n) WHERE (n:PhpFile OR n:PhpClass OR n:PhpRoute) AND n.projectId = $projectId "
            + "AND n.graphBuildId = $graphBuildId DETACH DELETE n")
    void rollbackSemanticLayer(@Param("projectId") Long projectId, @Param("graphBuildId") String graphBuildId);

    /** 整项目语义层清空：项目删除 / 清图入口 / 孤儿回收用（DETACH 一并清结构关系）。 */
    @Query("MATCH (n) WHERE (n:PhpFile OR n:PhpClass OR n:PhpRoute) AND n.projectId = $projectId "
            + "DETACH DELETE n")
    void deleteAllByProjectId(@Param("projectId") Long projectId);

    /** 全库 projectId 枚举：孤儿图对账用。 */
    @Query("MATCH (n) WHERE (n:PhpFile OR n:PhpClass OR n:PhpRoute) AND n.projectId IS NOT NULL "
            + "RETURN DISTINCT n.projectId")
    List<Long> findProjectIds();

    /** 图治理盘点：按项目统计 PHP 语义层节点数（返回 map 投影，SDN 多列需单值映射）。 */
    @Query("MATCH (n) WHERE (n:PhpFile OR n:PhpClass OR n:PhpRoute) AND n.projectId IS NOT NULL "
            + "WITH n.projectId AS projectId, count(n) AS cnt "
            + "RETURN {projectId: projectId, cnt: cnt}")
    List<Map<String, Object>> countSemanticNodesGroupByProject();
}
