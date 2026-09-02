package com.audit.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.sql.Connection;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Ensures host_assets.main_ip is not UNIQUE so one IP can map to multiple subsystem rows.
 * Hibernate historically created UK_qbf59acytas4c4rqob8ydrsrk on main_ip alone.
 */
@Component
@Order(-8)
public class HostAssetStorageMigration implements CommandLineRunner {

    private static final Logger logger = LoggerFactory.getLogger(HostAssetStorageMigration.class);

    private final JdbcTemplate jdbcTemplate;

    public HostAssetStorageMigration(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(String... args) {
        if (!isMySql() || !tableExists("host_assets")) {
            return;
        }
        try {
            dropUniqueIndexesOnMainIp();
            ensureLookupIndexes();
            ensureContainerColumns();
        } catch (Exception e) {
            logger.warn("Host asset storage migration skipped: {}", e.getMessage());
        }
    }

    private void ensureContainerColumns() {
        ensureColumn("namespace_name", "VARCHAR(255) NULL");
        ensureColumn("application", "VARCHAR(255) NULL");
        ensureColumn("service_name", "VARCHAR(255) NULL");
        ensureColumn("deployment", "VARCHAR(255) NULL");
        ensureColumn("container_group", "VARCHAR(512) NULL");
        ensureColumn("cpu", "VARCHAR(64) NULL");
        ensureColumn("memory", "VARCHAR(64) NULL");
        ensureColumn("image_ref", "VARCHAR(1024) NULL");
        ensureColumn("container_created_at", "VARCHAR(64) NULL");
    }

    private void ensureColumn(String columnName, String definition) {
        if (columnExists(columnName)) {
            return;
        }
        jdbcTemplate.execute("ALTER TABLE host_assets ADD COLUMN `" + columnName + "` " + definition);
        logger.info("Added host_assets column {}", columnName);
    }

    private boolean columnExists(String columnName) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.COLUMNS "
                        + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'host_assets' AND COLUMN_NAME = ?",
                Integer.class,
                columnName);
        return count != null && count > 0;
    }

    private void dropUniqueIndexesOnMainIp() {
        Set<String> uniqueIndexNames = new LinkedHashSet<>(jdbcTemplate.queryForList(
                "SELECT DISTINCT s.INDEX_NAME FROM information_schema.STATISTICS s "
                        + "WHERE s.TABLE_SCHEMA = DATABASE() "
                        + "AND s.TABLE_NAME = 'host_assets' "
                        + "AND s.NON_UNIQUE = 0 "
                        + "AND s.INDEX_NAME <> 'PRIMARY' "
                        + "AND s.COLUMN_NAME = 'main_ip'",
                String.class));

        for (String known : new String[]{
                "UK_qbf59acytas4c4rqob8ydrsrk",
                "uk_host_assets_main_ip",
                "uk_host_assets_main_ip_sub_system_name"
        }) {
            if (indexExists(known)) {
                uniqueIndexNames.add(known);
            }
        }

        for (String indexName : uniqueIndexNames) {
            if (!isSafeIndexName(indexName)) {
                continue;
            }
            jdbcTemplate.execute("ALTER TABLE host_assets DROP INDEX `" + indexName + "`");
            logger.info("Dropped host_assets unique index {}", indexName);
        }
    }

    private void ensureLookupIndexes() {
        if (!indexExists("idx_host_assets_main_ip")) {
            jdbcTemplate.execute("ALTER TABLE host_assets ADD INDEX idx_host_assets_main_ip (main_ip)");
            logger.info("Created host_assets index idx_host_assets_main_ip");
        }
        if (!indexExists("idx_host_assets_main_ip_sub_system_name")) {
            jdbcTemplate.execute(
                    "ALTER TABLE host_assets ADD INDEX idx_host_assets_main_ip_sub_system_name (main_ip, sub_system_name)");
            logger.info("Created host_assets index idx_host_assets_main_ip_sub_system_name");
        }
    }

    private boolean indexExists(String indexName) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.STATISTICS "
                        + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'host_assets' AND INDEX_NAME = ?",
                Integer.class,
                indexName);
        return count != null && count > 0;
    }

    private boolean tableExists(String table) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.TABLES "
                        + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
                Integer.class,
                table);
        return count != null && count > 0;
    }

    private boolean isMySql() {
        try (Connection connection = jdbcTemplate.getDataSource().getConnection()) {
            String product = connection.getMetaData().getDatabaseProductName();
            return product != null && product.toLowerCase().contains("mysql");
        } catch (Exception e) {
            logger.debug("Unable to detect database type: {}", e.getMessage());
            return false;
        }
    }

    private static boolean isSafeIndexName(String indexName) {
        return indexName != null && indexName.matches("[A-Za-z0-9_]+");
    }
}
