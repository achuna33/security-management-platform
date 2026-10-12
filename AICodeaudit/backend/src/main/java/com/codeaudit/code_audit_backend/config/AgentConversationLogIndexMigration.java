package com.codeaudit.code_audit_backend.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * 为 agent_conversation_log 补建 created_at 索引（TODO-124 Token 用量统计的数据源）：
 * 统计接口按时间范围聚合该表，原索引（defect/session/project/run_id）均不含 created_at，
 * 旧库需要启动时按需补建一次，与 {@link AiAuditResultColumnMigration} 同模式（幂等、失败不阻塞启动）。
 */
@Component
@Order(4)
public class AgentConversationLogIndexMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AgentConversationLogIndexMigration.class);

    private static final String TABLE = "agent_conversation_log";
    private static final String INDEX_NAME = "idx_conv_log_created";

    private final DataSource dataSource;

    public AgentConversationLogIndexMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (schema == null || schema.isEmpty()) {
                log.debug("No default catalog; skip {} creation", INDEX_NAME);
                return;
            }
            if (indexExists(conn, schema)) {
                return;
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("CREATE INDEX " + INDEX_NAME + " ON " + TABLE + " (created_at)");
                log.info("Created index {}.{} (token usage stats)", TABLE, INDEX_NAME);
            }
        } catch (Exception e) {
            log.warn("{} creation skipped or failed: {}", INDEX_NAME, e.getMessage());
        }
    }

    private boolean indexExists(Connection conn, String schema) throws Exception {
        String sql = "SELECT COUNT(*) FROM INFORMATION_SCHEMA.STATISTICS "
                + "WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND INDEX_NAME = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, schema);
            ps.setString(2, TABLE);
            ps.setString(3, INDEX_NAME);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }
}
