package com.audit.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Normalizes legacy/invalid user status values before other startup runners query users.
 */
@Component
@Order(0)
public class UserStatusDataFix implements CommandLineRunner {

    private static final Logger logger = LoggerFactory.getLogger(UserStatusDataFix.class);

    private final JdbcTemplate jdbcTemplate;

    public UserStatusDataFix(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(String... args) {
        try {
            Integer updated = jdbcTemplate.update(
                    "UPDATE users SET status = 'active' "
                            + "WHERE status IS NULL OR TRIM(status) = '' "
                            + "OR status NOT IN ('active', 'inactive')");
            if (updated != null && updated > 0) {
                logger.info("Normalized {} user(s) with invalid status to 'active'", updated);
            }
        } catch (Exception e) {
            // Column may not exist yet on very old schemas; ddl-auto=update will add it.
            logger.debug("User status normalization skipped: {}", e.getMessage());
        }
    }
}
