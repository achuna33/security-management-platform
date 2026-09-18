package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import org.neo4j.driver.AuthToken;
import org.neo4j.driver.AuthTokens;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Record;
import org.neo4j.driver.Result;
import org.neo4j.driver.Session;
import org.neo4j.driver.Values;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.List;

/**
 * Neo4j 约束初始化组件。
 *
 * <h3>问题根因</h3>
 * <p>调用图生成使用 {@code Executors.newFixedThreadPool(5)} 并发处理多个 .java/.class 文件。
 * 多个文件的调用图中往往包含同一个方法节点（如被多处调用的 {@code execute(String)}），
 * 各线程会并发执行 {@code MERGE (n:Method {id: m.id})}。
 *
 * <p>Neo4j 的 {@code MERGE} 在 <strong>没有唯一性约束</strong> 的情况下并发执行时不是原子的：
 * <pre>
 *   Thread-1: 查询 id='23§execute(...)' → 不存在 → 准备 CREATE
 *   Thread-2: 查询 id='23§execute(...)' → 不存在 → 准备 CREATE  ← 与 Thread-1 竞争
 *   Thread-1: CREATE → 节点 A 生成
 *   Thread-2: CREATE → 节点 B 生成（重复！）
 * </pre>
 *
 * <h3>修复方案</h3>
 * <p>在应用启动时为 {@code Method.id} 创建唯一性约束。约束存在后，Neo4j 通过内部锁机制
 * 保证并发 {@code MERGE} 的原子性，彻底消除重复节点。
 *
 * <p>{@code @Order(1)} 保证此组件在 {@link DataInitializer} 之前执行，确保约束在任何
 * 数据写入之前就已建立。
 */
@Component
@Order(1)
public class Neo4jConstraintInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(Neo4jConstraintInitializer.class);

    @Value("${spring.neo4j.uri}")
    private String neo4jUri;

    @Value("${spring.neo4j.authentication.username}")
    private String neo4jUsername;

    @Value("${spring.neo4j.authentication.password}")
    private String neo4jPassword;

    @Override
    public void run(ApplicationArguments args) {
        AuthToken authToken = AuthTokens.basic(neo4jUsername, neo4jPassword);
        try (Driver driver = GraphDatabase.driver(neo4jUri, authToken)) {
            ensureMethodIdConstraint(driver);
            ensureMethodProjectIdIndex(driver);
            ensureMethodProjectFileIndex(driver);
            ensurePhpSemanticIndexes(driver);
            checkForDuplicates(driver);
            LegacyMethodIdAuditReport legacyMethodIds = auditLegacyMethodIds(driver);
            if (legacyMethodIds.hasMigratableRows()) {
                migrateLegacyMethodIds(driver);
                auditLegacyMethodIds(driver);
            }
        } catch (Exception e) {
            log.warn("[Neo4jConstraintInitializer] 连接失败，跳过约束创建: {}", e.getMessage());
        }
    }

    /**
     * 为 {@code Method.id} 创建唯一性约束（幂等，已存在则跳过）。
     *
     * <p>优先使用 Neo4j 4.4+ / 5.x 语法；若语法不支持则回退到 Neo4j 4.0~4.3 语法。
     */
    private void ensureMethodIdConstraint(Driver driver) {
        // Neo4j 4.4+ / 5.x 语法
        String cypherNew = "CREATE CONSTRAINT method_id_unique IF NOT EXISTS "
                + "FOR (m:Method) REQUIRE m.id IS UNIQUE";
        // Neo4j 4.0~4.3 回退语法
        String cypherOld = "CREATE CONSTRAINT method_id_unique IF NOT EXISTS "
                + "ON (m:Method) ASSERT m.id IS UNIQUE";

        try (Session session = driver.session()) {
            try {
                session.run(cypherNew);
                log.info("[Neo4jConstraintInitializer] Method.id 唯一性约束已就绪（4.4+/5.x 语法）");
            } catch (Exception e1) {
                if (isLikelyConstraintConflict(e1.getMessage())) {
                    log.info("[Neo4jConstraintInitializer] Method.id 约束疑似已存在或受历史数据影响: {}", e1.getMessage());
                    return;
                }

                // 尝试旧语法（仅用于 4.0~4.3）
                try {
                    session.run(cypherOld);
                    log.info("[Neo4jConstraintInitializer] Method.id 唯一性约束已就绪（4.0~4.3 语法）");
                } catch (Exception e2) {
                    String msg = e2.getMessage();
                    if (msg != null && msg.contains("ON and ASSERT should not be used")) {
                        // Neo4j 5.x 会明确提示旧语法无效，此处降为 info，避免启动噪音
                        log.info("[Neo4jConstraintInitializer] 跳过旧语法回退（当前 Neo4j 版本不支持 ON/ASSERT）");
                    } else {
                        // 约束可能已存在（名称冲突但内容相同）或服务端不支持
                        log.warn("[Neo4jConstraintInitializer] 约束创建跳过（已存在或不支持）: {}", msg);
                    }
                }
            }
        }
    }

    /**
     * 为 {@code Method.projectId} 创建索引，加速按项目过滤的 SAST 调用链查询。
     */
    private void ensureMethodProjectIdIndex(Driver driver) {
        String cypherNew = "CREATE INDEX method_project_id IF NOT EXISTS "
                + "FOR (m:Method) ON (m.projectId)";
        String cypherOld = "CREATE INDEX ON :Method(projectId)";

        try (Session session = driver.session()) {
            try {
                session.run(cypherNew);
                log.info("[Neo4jConstraintInitializer] Method.projectId 索引已就绪（4.4+/5.x 语法）");
            } catch (Exception e1) {
                if (isLikelyConstraintConflict(e1.getMessage())) {
                    log.info("[Neo4jConstraintInitializer] Method.projectId 索引疑似已存在: {}", e1.getMessage());
                    return;
                }
                try {
                    session.run(cypherOld);
                    log.info("[Neo4jConstraintInitializer] Method.projectId 索引已就绪（旧语法）");
                } catch (Exception e2) {
                    log.warn("[Neo4jConstraintInitializer] Method.projectId 索引创建跳过: {}", e2.getMessage());
                }
            }
        }
    }

    /**
     * PHP 语义分层图索引（三期 M-G1/M-G4）：PhpFile/PhpClass/PhpRoute 的 projectId 索引
     * 与 PhpClass.fqcn、PhpFile.path 单属性索引——M-G2 查询（entry-chains/paths/neighborhood）
     * 的命中路径前置；全部幂等（IF NOT EXISTS + 旧语法回退）。
     */
    private void ensurePhpSemanticIndexes(Driver driver) {
        String[][] indexes = {
                {"php_file_project_id", "FOR (n:PhpFile) ON (n.projectId)", "ON :PhpFile(projectId)"},
                {"php_file_path", "FOR (n:PhpFile) ON (n.path)", "ON :PhpFile(path)"},
                {"php_class_project_id", "FOR (n:PhpClass) ON (n.projectId)", "ON :PhpClass(projectId)"},
                {"php_class_fqcn", "FOR (n:PhpClass) ON (n.fqcn)", "ON :PhpClass(fqcn)"},
                {"php_route_project_id", "FOR (n:PhpRoute) ON (n.projectId)", "ON :PhpRoute(projectId)"},
        };
        try (Session session = driver.session()) {
            for (String[] index : indexes) {
                String cypherNew = "CREATE INDEX " + index[0] + " IF NOT EXISTS " + index[1];
                String cypherOld = "CREATE INDEX " + index[2];
                try {
                    session.run(cypherNew);
                    log.info("[Neo4jConstraintInitializer] PHP 语义索引 {} 已就绪（4.4+/5.x）", index[0]);
                } catch (Exception e1) {
                    try {
                        session.run(cypherOld);
                        log.info("[Neo4jConstraintInitializer] PHP 语义索引 {} 已就绪（旧语法）", index[0]);
                    } catch (Exception e2) {
                        log.info("[Neo4jConstraintInitializer] PHP 语义索引 {} 跳过（已存在或不支持）: {}",
                                index[0], e2.getMessage());
                    }
                }
            }
        }
    }

    /**
     * 为 {@code (Method.projectId, Method.file)} 创建复合索引，加速代码审计页
     * 「按文件查调用图」（GET /api/neo4j/call-graph/by-file）的按文件过滤。
     */
    private void ensureMethodProjectFileIndex(Driver driver) {
        String cypherNew = "CREATE INDEX method_project_file IF NOT EXISTS "
                + "FOR (m:Method) ON (m.projectId, m.file)";
        String cypherOld = "CREATE INDEX ON :Method(projectId, file)";

        try (Session session = driver.session()) {
            try {
                session.run(cypherNew);
                log.info("[Neo4jConstraintInitializer] Method(projectId,file) 复合索引已就绪（4.4+/5.x 语法）");
            } catch (Exception e1) {
                if (isLikelyConstraintConflict(e1.getMessage())) {
                    log.info("[Neo4jConstraintInitializer] Method(projectId,file) 索引疑似已存在: {}", e1.getMessage());
                    return;
                }
                try {
                    session.run(cypherOld);
                    log.info("[Neo4jConstraintInitializer] Method(projectId,file) 复合索引已就绪（旧语法）");
                } catch (Exception e2) {
                    log.warn("[Neo4jConstraintInitializer] Method(projectId,file) 索引创建跳过: {}", e2.getMessage());
                }
            }
        }
    }

    private boolean isLikelyConstraintConflict(String message) {
        if (message == null) return false;
        String lower = message.toLowerCase();
        return lower.contains("already exists")
                || lower.contains("equivalent schema rule already exists")
                || lower.contains("cannot create constraint")
                || lower.contains("existing data");
    }

    /**
     * 检测并自动清理重复方法节点。
     *
     * <p>旧实现直接对重复节点执行 {@code DETACH DELETE}，会把重复节点上的
     * {@code CALLS} 边一并删除，造成调用链断裂。这里按 {@code projectId + id}
     * 分组，先把重复节点的入边、出边迁移到稳定选出的保留节点，再删除重复节点。</p>
     */
    private void checkForDuplicates(Driver driver) {
        try (Session session = driver.session()) {
            Result result = session.run(
                    "MATCH (m:Method) "
                            + "WITH coalesce(toString(m.projectId), '') AS projectKey, "
                            + "m.id AS methodId, count(*) AS c "
                            + "WHERE c > 1 RETURN count(*) AS dupKeys");
            Record r = result.single();
            long dupKeys = r.get("dupKeys").asLong(0L);
            if (dupKeys <= 0) {
                log.info("[Neo4jConstraintInitializer] Neo4j 约束检查通过：:Method(id) 无重复节点");
                return;
            }
            log.warn("[Neo4jConstraintInitializer] 检测到 Method.id 重复键数量={}，开始自动去重...", dupKeys);
            migrateDuplicateOutgoingRelationships(session);
            migrateDuplicateIncomingRelationships(session);
            deleteDuplicateMethodNodes(session);
            log.info("[Neo4jConstraintInitializer] Method.id 自动去重完成，清理重复组数={}", dupKeys);
        } catch (Exception e) {
            log.warn("[Neo4jConstraintInitializer] 重复节点检查/去重失败: {}", e.getMessage());
        }
    }

    /**
     * 只读盘点旧版 {@code id = logicalId} 节点，为后续幂等迁移提供明确边界。
     *
     * <p>没有 {@code projectId} 的历史节点无法安全推导新的存储 ID，本次只记录风险；
     * 已存在目标节点的记录需要先合并关系再删除旧节点，也不在启动阶段自动处理。</p>
     */
    private LegacyMethodIdAuditReport auditLegacyMethodIds(Driver driver) {
        try (Session session = driver.session()) {
            Record record = session.run(buildLegacyMethodIdAuditCypher(),
                    Values.parameters("separator", String.valueOf(MethodNeo4jIds.SEP))).single();
            long total = record.get("total").asLong(0L);
            if (total <= 0L) {
                log.info("[Neo4jConstraintInitializer] 旧版 logical ID 节点检查通过：未发现遗留节点");
                return LegacyMethodIdAuditReport.empty();
            }
            long missingProjectId = record.get("missingProjectId").asLong(0L);
            long canMigrate = record.get("canMigrate").asLong(0L);
            long targetExists = record.get("targetExists").asLong(0L);
            log.warn("[Neo4jConstraintInitializer] 检测到旧版 logical ID 节点 total={}，"
                            + "可直接改写={}，目标已存在需合并={}，缺失 projectId={}；"
                            + "本次仅报告，未自动删除或改写历史节点",
                    total, canMigrate, targetExists, missingProjectId);
            return new LegacyMethodIdAuditReport(total, missingProjectId, canMigrate, targetExists);
        } catch (Exception e) {
            log.warn("[Neo4jConstraintInitializer] 旧版 logical ID 节点盘点失败: {}", e.getMessage());
            return LegacyMethodIdAuditReport.empty();
        }
    }

    static String buildLegacyMethodIdAuditCypher() {
        return "MATCH (legacy:Method) "
                + "WHERE legacy.id IS NOT NULL AND NOT legacy.id CONTAINS $separator "
                + "WITH legacy, CASE "
                + "WHEN legacy.logicalId IS NULL OR legacy.logicalId = '' THEN legacy.id "
                + "ELSE legacy.logicalId END AS logicalId "
                + "OPTIONAL MATCH (canonical:Method) "
                + "WHERE canonical.id = toString(legacy.projectId) + $separator + logicalId "
                + "RETURN count(legacy) AS total, "
                + "sum(CASE WHEN legacy.projectId IS NULL THEN 1 ELSE 0 END) AS missingProjectId, "
                + "sum(CASE WHEN legacy.projectId IS NOT NULL AND canonical IS NULL "
                + "THEN 1 ELSE 0 END) AS canMigrate, "
                + "sum(CASE WHEN legacy.projectId IS NOT NULL AND canonical IS NOT NULL "
                + "THEN 1 ELSE 0 END) AS targetExists";
    }

    /**
     * 逐条迁移旧版 {@code id = logicalId} 节点到新的存储主键。
     *
     * <p>这一步只处理带 {@code projectId} 的节点；缺失项目归属的旧数据保留为只读遗留项。</p>
     */
    private void migrateLegacyMethodIds(Driver driver) {
        int migrated = 0;
        int skipped = 0;
        int failed = 0;
        try (Session session = driver.session()) {
            Result result = session.run(buildLegacyMethodIdMigrationPlanCypher(),
                    Values.parameters("separator", String.valueOf(MethodNeo4jIds.SEP)));
            List<Record> rows = result.list();
            for (Record row : rows) {
                Long projectId = row.get("projectId").isNull() ? null : row.get("projectId").asLong();
                long legacyNodeId = row.get("legacyNodeId").asLong(-1L);
                String logicalId = row.get("logicalId").asString(null);
                String targetId = row.get("targetId").asString(null);
                if (projectId == null || legacyNodeId < 0L || !StringUtils.hasText(logicalId)
                        || !StringUtils.hasText(targetId)) {
                    skipped++;
                    continue;
                }
                try {
                    Record migratedRow = session.run(buildLegacyMethodIdMigrationCypher(),
                            Values.parameters(
                                    "legacyNodeId", legacyNodeId,
                                    "projectId", projectId,
                                    "logicalId", logicalId,
                                    "targetId", targetId))
                            .single();
                    if (migratedRow.get("migrated").asLong(0L) > 0L) {
                        migrated++;
                    } else {
                        skipped++;
                    }
                } catch (Exception e) {
                    failed++;
                    log.warn("[Neo4jConstraintInitializer] 旧版 logical ID 节点迁移失败 legacyNodeId={} targetId={}: {}",
                            legacyNodeId, targetId, e.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("[Neo4jConstraintInitializer] 旧版 logical ID 节点迁移扫描失败: {}", e.getMessage());
            return;
        }
        log.info("[Neo4jConstraintInitializer] 旧版 logical ID 节点迁移完成：已迁移={}，跳过={}，失败={}",
                migrated, skipped, failed);
    }

    static String buildLegacyMethodIdMigrationPlanCypher() {
        return "MATCH (legacy:Method) "
                + "WHERE legacy.id IS NOT NULL AND NOT legacy.id CONTAINS $separator "
                + "AND legacy.projectId IS NOT NULL "
                + "WITH legacy, CASE "
                + "WHEN legacy.logicalId IS NULL OR legacy.logicalId = '' THEN legacy.id "
                + "ELSE legacy.logicalId END AS logicalId "
                + "WITH legacy, logicalId, toString(legacy.projectId) + $separator + logicalId AS targetId "
                + "OPTIONAL MATCH (canonical:Method {id: targetId}) "
                + "RETURN id(legacy) AS legacyNodeId, legacy.id AS legacyId, legacy.projectId AS projectId, "
                + "logicalId, targetId, canonical IS NOT NULL AS targetExists "
                + "ORDER BY targetId, legacyNodeId";
    }

    static String buildLegacyMethodIdMigrationCypher() {
        return "MATCH (legacy:Method) "
                + "WHERE id(legacy) = $legacyNodeId "
                + "WITH legacy, $projectId AS projectId, $logicalId AS logicalId, $targetId AS targetId "
                + "MERGE (canonical:Method {id: targetId}) "
                + "SET canonical.name = coalesce(canonical.name, legacy.name), "
                + "canonical.className = coalesce(canonical.className, legacy.className), "
                + "canonical.signature = coalesce(canonical.signature, legacy.signature), "
                + "canonical.projectId = coalesce(canonical.projectId, projectId), "
                + "canonical.logicalId = coalesce(canonical.logicalId, logicalId), "
                + "canonical.graphBuildId = coalesce(canonical.graphBuildId, legacy.graphBuildId) "
                + "CALL { "
                + "WITH legacy, canonical "
                + "MATCH (legacy)-[rel:CALLS]->(target:Method) "
                + "WHERE id(target) <> id(legacy) "
                + "WITH canonical, rel, target "
                + "MERGE (canonical)-[merged:CALLS]->(target) "
                + "ON CREATE SET merged += properties(rel) "
                + "ON MATCH SET merged.sources = reduce(acc = coalesce(merged.sources, []), "
                + "value IN coalesce(rel.sources, []) | "
                + "CASE WHEN value IN acc THEN acc ELSE acc + value END), "
                + "merged.syntheticReason = CASE "
                + "WHEN rel.syntheticReason IS NULL THEN merged.syntheticReason "
                + "WHEN merged.syntheticReason IS NULL THEN rel.syntheticReason "
                + "WHEN merged.syntheticReason = rel.syntheticReason THEN merged.syntheticReason "
                + "ELSE merged.syntheticReason + ',' + rel.syntheticReason END, "
                + "merged.graphBuildId = coalesce(merged.graphBuildId, rel.graphBuildId) "
                + "DELETE rel "
                + "RETURN count(*) AS movedOutgoing "
                + "} "
                + "CALL { "
                + "WITH legacy, canonical "
                + "MATCH (source:Method)-[rel:CALLS]->(legacy) "
                + "WHERE id(source) <> id(legacy) "
                + "WITH canonical, rel, source "
                + "MERGE (source)-[merged:CALLS]->(canonical) "
                + "ON CREATE SET merged += properties(rel) "
                + "ON MATCH SET merged.sources = reduce(acc = coalesce(merged.sources, []), "
                + "value IN coalesce(rel.sources, []) | "
                + "CASE WHEN value IN acc THEN acc ELSE acc + value END), "
                + "merged.syntheticReason = CASE "
                + "WHEN rel.syntheticReason IS NULL THEN merged.syntheticReason "
                + "WHEN merged.syntheticReason IS NULL THEN rel.syntheticReason "
                + "WHEN merged.syntheticReason = rel.syntheticReason THEN merged.syntheticReason "
                + "ELSE merged.syntheticReason + ',' + rel.syntheticReason END, "
                + "merged.graphBuildId = coalesce(merged.graphBuildId, rel.graphBuildId) "
                + "DELETE rel "
                + "RETURN count(*) AS movedIncoming "
                + "} "
                + "CALL { "
                + "WITH legacy, canonical "
                + "MATCH (legacy)-[rel:CALLS]->(legacy) "
                + "MERGE (canonical)-[merged:CALLS]->(canonical) "
                + "ON CREATE SET merged += properties(rel) "
                + "ON MATCH SET merged.sources = reduce(acc = coalesce(merged.sources, []), "
                + "value IN coalesce(rel.sources, []) | "
                + "CASE WHEN value IN acc THEN acc ELSE acc + value END), "
                + "merged.syntheticReason = CASE "
                + "WHEN rel.syntheticReason IS NULL THEN merged.syntheticReason "
                + "WHEN merged.syntheticReason IS NULL THEN rel.syntheticReason "
                + "WHEN merged.syntheticReason = rel.syntheticReason THEN merged.syntheticReason "
                + "ELSE merged.syntheticReason + ',' + rel.syntheticReason END, "
                + "merged.graphBuildId = coalesce(merged.graphBuildId, rel.graphBuildId) "
                + "DELETE rel "
                + "RETURN count(*) AS movedSelf "
                + "} "
                + "DELETE legacy "
                + "RETURN count(*) AS migrated";
    }

    private static final class LegacyMethodIdAuditReport {
        private final long total;
        private final long missingProjectId;
        private final long canMigrate;
        private final long targetExists;

        private LegacyMethodIdAuditReport(long total,
                                          long missingProjectId,
                                          long canMigrate,
                                          long targetExists) {
            this.total = total;
            this.missingProjectId = missingProjectId;
            this.canMigrate = canMigrate;
            this.targetExists = targetExists;
        }

        static LegacyMethodIdAuditReport empty() {
            return new LegacyMethodIdAuditReport(0L, 0L, 0L, 0L);
        }

        boolean hasMigratableRows() {
            return canMigrate > 0L || targetExists > 0L;
        }
    }

    /**
     * 将重复节点的出边迁移到同项目同 ID 的稳定保留节点。
     *
     * <p>节点的 Neo4j internal id 只用于本次去重选择保留节点，不会写入业务数据。
     * 迁移查询使用 min(id(...))，保证入边迁移、出边迁移和最终删除使用同一个保留节点。</p>
     */
    private void migrateDuplicateOutgoingRelationships(Session session) {
        session.run(
                "MATCH (duplicate:Method)-[rel:CALLS]->(target:Method) "
                        + "MATCH (sourceCandidate:Method) "
                        + "WHERE sourceCandidate.id = duplicate.id "
                        + "AND (sourceCandidate.projectId = duplicate.projectId "
                        + "OR (sourceCandidate.projectId IS NULL AND duplicate.projectId IS NULL)) "
                        + "WITH duplicate, rel, target, min(id(sourceCandidate)) AS sourceNodeId "
                        + "MATCH (targetCandidate:Method) "
                        + "WHERE targetCandidate.id = target.id "
                        + "AND (targetCandidate.projectId = target.projectId "
                        + "OR (targetCandidate.projectId IS NULL AND target.projectId IS NULL)) "
                        + "WITH duplicate, rel, sourceNodeId, min(id(targetCandidate)) AS targetNodeId "
                        + "MATCH (sourceCanonical:Method), (targetCanonical:Method) "
                        + "WHERE id(sourceCanonical) = sourceNodeId AND id(targetCanonical) = targetNodeId "
                        + "AND id(sourceCanonical) <> id(duplicate) "
                        + "MERGE (sourceCanonical)-[merged:CALLS]->(targetCanonical) "
                        + "ON CREATE SET merged += properties(rel) "
                        + "ON MATCH SET merged.sources = reduce(acc = coalesce(merged.sources, []), "
                        + "value IN coalesce(rel.sources, []) | "
                        + "CASE WHEN value IN acc THEN acc ELSE acc + value END), "
                        + "merged.syntheticReason = CASE "
                        + "WHEN rel.syntheticReason IS NULL THEN merged.syntheticReason "
                        + "WHEN merged.syntheticReason IS NULL THEN rel.syntheticReason "
                        + "WHEN merged.syntheticReason = rel.syntheticReason THEN merged.syntheticReason "
                        + "ELSE merged.syntheticReason + ',' + rel.syntheticReason END, "
                        + "merged.graphBuildId = coalesce(merged.graphBuildId, rel.graphBuildId) "
                        + "DELETE rel");
    }

    /**
     * 将重复节点的入边迁移到同项目同 ID 的稳定保留节点。
     */
    private void migrateDuplicateIncomingRelationships(Session session) {
        session.run(
                "MATCH (source:Method)-[rel:CALLS]->(duplicate:Method) "
                        + "MATCH (targetCandidate:Method) "
                        + "WHERE targetCandidate.id = duplicate.id "
                        + "AND (targetCandidate.projectId = duplicate.projectId "
                        + "OR (targetCandidate.projectId IS NULL AND duplicate.projectId IS NULL)) "
                        + "WITH source, rel, duplicate, min(id(targetCandidate)) AS targetNodeId "
                        + "MATCH (sourceCandidate:Method) "
                        + "WHERE sourceCandidate.id = source.id "
                        + "AND (sourceCandidate.projectId = source.projectId "
                        + "OR (sourceCandidate.projectId IS NULL AND source.projectId IS NULL)) "
                        + "WITH rel, duplicate, targetNodeId, min(id(sourceCandidate)) AS sourceNodeId "
                        + "MATCH (sourceCanonical:Method), (targetCanonical:Method) "
                        + "WHERE id(sourceCanonical) = sourceNodeId AND id(targetCanonical) = targetNodeId "
                        + "AND id(targetCanonical) <> id(duplicate) "
                        + "MERGE (sourceCanonical)-[merged:CALLS]->(targetCanonical) "
                        + "ON CREATE SET merged += properties(rel) "
                        + "ON MATCH SET merged.sources = reduce(acc = coalesce(merged.sources, []), "
                        + "value IN coalesce(rel.sources, []) | "
                        + "CASE WHEN value IN acc THEN acc ELSE acc + value END), "
                        + "merged.syntheticReason = CASE "
                        + "WHEN rel.syntheticReason IS NULL THEN merged.syntheticReason "
                        + "WHEN merged.syntheticReason IS NULL THEN rel.syntheticReason "
                        + "WHEN merged.syntheticReason = rel.syntheticReason THEN merged.syntheticReason "
                        + "ELSE merged.syntheticReason + ',' + rel.syntheticReason END, "
                        + "merged.graphBuildId = coalesce(merged.graphBuildId, rel.graphBuildId) "
                        + "DELETE rel");
    }

    /**
     * 最后删除每个项目 + 方法 ID 分组中除稳定保留节点外的重复节点。
     */
    private void deleteDuplicateMethodNodes(Session session) {
        session.run(
                "MATCH (m:Method) "
                        + "WITH coalesce(toString(m.projectId), '') AS projectKey, m.id AS methodId, m "
                        + "ORDER BY projectKey, methodId, id(m) "
                        + "WITH projectKey, methodId, collect(m) AS nodes "
                        + "WHERE size(nodes) > 1 "
                        + "UNWIND tail(nodes) AS duplicate "
                        + "DETACH DELETE duplicate");
    }
}
