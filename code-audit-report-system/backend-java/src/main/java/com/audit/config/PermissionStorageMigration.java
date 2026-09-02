package com.audit.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.sql.Connection;
import java.util.Arrays;
import java.util.List;

/**
 * Repairs legacy MyISAM permission tables so permission mappings can enforce referential integrity.
 */
@Component
@Order(-10)
public class PermissionStorageMigration implements CommandLineRunner {

    private static final Logger logger = LoggerFactory.getLogger(PermissionStorageMigration.class);

    private final JdbcTemplate jdbcTemplate;

    public PermissionStorageMigration(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(String... args) {
        if (!isMySql()) {
            return;
        }
        try {
            deleteOrphanMappings();
            for (String table : Arrays.asList("permissions", "user_permissions", "role_permissions")) {
                convertToInnoDb(table);
            }
            addForeignKeyIfMissing(
                    "role_permissions",
                    "permission_id",
                    "permissions",
                    "id",
                    "fk_role_permissions_permission");
            addForeignKeyIfMissing(
                    "user_permissions",
                    "permission_id",
                    "permissions",
                    "id",
                    "fk_user_permissions_permission");
            addForeignKeyIfMissing(
                    "user_permissions",
                    "user_id",
                    "users",
                    "id",
                    "fk_user_permissions_user");
        } catch (Exception e) {
            logger.warn("Permission storage migration skipped: {}", e.getMessage());
        }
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

    private void deleteOrphanMappings() {
        if (tableExists("role_permissions") && tableExists("permissions")) {
            int deleted = jdbcTemplate.update(
                    "DELETE rp FROM role_permissions rp "
                            + "LEFT JOIN permissions p ON p.id = rp.permission_id "
                            + "WHERE p.id IS NULL");
            logDeletedOrphans("role_permissions", deleted);
        }
        if (tableExists("user_permissions") && tableExists("permissions") && tableExists("users")) {
            int deleted = jdbcTemplate.update(
                    "DELETE up FROM user_permissions up "
                            + "LEFT JOIN permissions p ON p.id = up.permission_id "
                            + "LEFT JOIN users u ON u.id = up.user_id "
                            + "WHERE p.id IS NULL OR u.id IS NULL");
            logDeletedOrphans("user_permissions", deleted);
        }
    }

    private void convertToInnoDb(String table) {
        if (!tableExists(table)) {
            return;
        }
        List<String> engines = jdbcTemplate.queryForList(
                "SELECT ENGINE FROM information_schema.TABLES "
                        + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
                String.class,
                table);
        if (!engines.isEmpty() && !"InnoDB".equalsIgnoreCase(engines.get(0))) {
            jdbcTemplate.execute("ALTER TABLE `" + table + "` ENGINE=InnoDB");
            logger.info("Converted {} table to InnoDB", table);
        }
    }

    private void addForeignKeyIfMissing(
            String table,
            String column,
            String referencedTable,
            String referencedColumn,
            String constraintName) {
        if (!tableExists(table) || !tableExists(referencedTable)) {
            return;
        }
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.KEY_COLUMN_USAGE "
                        + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? "
                        + "AND COLUMN_NAME = ? AND REFERENCED_TABLE_NAME = ? "
                        + "AND REFERENCED_COLUMN_NAME = ?",
                Integer.class,
                table,
                column,
                referencedTable,
                referencedColumn);
        if (count != null && count > 0) {
            return;
        }
        jdbcTemplate.execute(
                "ALTER TABLE `" + table + "` ADD CONSTRAINT `" + constraintName + "` "
                        + "FOREIGN KEY (`" + column + "`) REFERENCES `" + referencedTable
                        + "` (`" + referencedColumn + "`) ON DELETE CASCADE");
        logger.info("Added foreign key {} on {}.{}", constraintName, table, column);
    }

    private boolean tableExists(String table) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.TABLES "
                        + "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
                Integer.class,
                table);
        return count != null && count > 0;
    }

    private void logDeletedOrphans(String table, int deleted) {
        if (deleted > 0) {
            logger.warn("Deleted {} orphan mapping(s) from {}", deleted, table);
        }
    }
}
