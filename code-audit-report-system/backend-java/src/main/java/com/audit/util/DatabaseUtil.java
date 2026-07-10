package com.audit.util;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Standalone database maintenance utility. Credentials are read from environment variables.
 * Usage: DB_URL=... DB_USERNAME=... DB_PASSWORD=... mvn -q exec:java -Dexec.mainClass=com.audit.util.DatabaseUtil
 */
public class DatabaseUtil {
    private static final Logger logger = LoggerFactory.getLogger(DatabaseUtil.class);

    public static void main(String[] args) {
        String url = System.getenv("DB_URL");
        String username = System.getenv("DB_USERNAME");
        String password = System.getenv("DB_PASSWORD");

        if (url == null || username == null || password == null) {
            logger.error("Set DB_URL, DB_USERNAME, and DB_PASSWORD environment variables before running.");
            System.exit(1);
        }

        try (Connection connection = DriverManager.getConnection(url, username, password);
             Statement statement = connection.createStatement()) {
            String dropTableSQL = "DROP TABLE IF EXISTS security_designs";
            statement.executeUpdate(dropTableSQL);
            logger.info("Executed: {}", dropTableSQL);
        } catch (Exception e) {
            logger.error("Database operation failed: {}", e.getMessage(), e);
            System.exit(1);
        }
    }
}
