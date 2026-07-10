package com.codeaudit.code_audit_backend.config;

import org.neo4j.driver.AuthToken;
import org.neo4j.driver.AuthTokens;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Record;
import org.neo4j.driver.Result;
import org.neo4j.driver.Session;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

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
            checkForDuplicates(driver);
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

    private boolean isLikelyConstraintConflict(String message) {
        if (message == null) return false;
        String lower = message.toLowerCase();
        return lower.contains("already exists")
                || lower.contains("equivalent schema rule already exists")
                || lower.contains("cannot create constraint")
                || lower.contains("existing data");
    }

    /**
     * 检测并自动清理 {@code Method.id} 重复节点（保留每组第一个，删除其余）。
     */
    private void checkForDuplicates(Driver driver) {
        try (Session session = driver.session()) {
            Result result = session.run(
                    "MATCH (m:Method) WITH m.id AS id, count(*) AS c WHERE c > 1 RETURN count(*) AS dupKeys");
            Record r = result.single();
            long dupKeys = r.get("dupKeys").asLong(0L);
            if (dupKeys <= 0) {
                log.info("[Neo4jConstraintInitializer] Neo4j 约束检查通过：:Method(id) 无重复节点");
                return;
            }
            log.warn("[Neo4jConstraintInitializer] 检测到 Method.id 重复键数量={}，开始自动去重...", dupKeys);
            Result dedup = session.run(
                    "MATCH (m:Method) WITH m.id AS id, collect(m) AS nodes WHERE size(nodes) > 1 "
                            + "FOREACH (n IN tail(nodes) | DETACH DELETE n) "
                            + "RETURN count(*) AS cleanedGroups");
            Record cleaned = dedup.single();
            long cleanedGroups = cleaned.get("cleanedGroups").asLong(0L);
            log.info("[Neo4jConstraintInitializer] Method.id 自动去重完成，清理重复组数={}", cleanedGroups);
        } catch (Exception e) {
            log.warn("[Neo4jConstraintInitializer] 重复节点检查/去重失败: {}", e.getMessage());
        }
    }
}
