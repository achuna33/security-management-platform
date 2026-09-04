package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 注意：H2（MySQL 模式）下 ALTER ... MODIFY COLUMN 的 TEXT/MEDIUMTEXT 别名不会真正加宽列、
 * INFORMATION_SCHEMA 的 DATA_TYPE 名称也与 MySQL 不同——列加宽效果只能在真实 MySQL 上由
 * ALTER 语句本身保证。这里只断言可移植行为：迁移可重复执行、不报错、不丢已有数据。
 */
class FindingEvidenceJsonColumnMigrationTest {

    @Test
    void upgradesShortColumnIsIdempotentAndKeepsData() throws Exception {
        DataSource dataSource = dataSource("short");
        createSchema(dataSource, "VARCHAR(255)");
        execute(dataSource, "INSERT INTO finding_evidence (id, evidence_json) VALUES (1, '" + pad('a', 200) + "')");

        FindingEvidenceJsonColumnMigration migration = new FindingEvidenceJsonColumnMigration(dataSource);
        migration.run(null);
        migration.run(null);

        assertEquals(200, readLength(dataSource, 1));
    }

    @Test
    void runOnLargeColumnKeepsDataIntact() throws Exception {
        DataSource dataSource = dataSource("large");
        createSchema(dataSource, "MEDIUMTEXT");
        execute(dataSource, "INSERT INTO finding_evidence (id, evidence_json) VALUES (1, '" + pad('c', 70_000) + "')");

        new FindingEvidenceJsonColumnMigration(dataSource).run(null);

        assertEquals(70_000, readLength(dataSource, 1));
    }

    private DataSource dataSource(String suffix) {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setDriverClassName("org.h2.Driver");
        dataSource.setUrl("jdbc:h2:mem:finding-evidence-json-" + suffix
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        dataSource.setUsername("sa");
        dataSource.setPassword("");
        return dataSource;
    }

    private void createSchema(DataSource dataSource, String columnDefinition) throws Exception {
        execute(dataSource, "CREATE TABLE finding_evidence (id BIGINT PRIMARY KEY, evidence_json "
                + columnDefinition + ")");
    }

    private void execute(DataSource dataSource, String sql) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private int readLength(DataSource dataSource, long id) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(
                     "SELECT LENGTH(evidence_json) FROM finding_evidence WHERE id = " + id)) {
            assertTrue(resultSet.next());
            return resultSet.getInt(1);
        }
    }

    private static String pad(char c, int length) {
        StringBuilder builder = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            builder.append(c);
        }
        return builder.toString();
    }
}
