package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.controller.PhpSuppressionController;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 误报基线 REST 薄层测试（直接调用，覆盖参数解析与透传）。
 */
class PhpSuppressionControllerTest {

    private PhpSuppressionController controller;
    private PhpFindingBaselineService service;

    @BeforeEach
    void setUp() {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setDriverClassName("org.h2.Driver");
        dataSource.setUrl("jdbc:h2:mem:php_suppression_ctrl_" + System.nanoTime()
                + ";MODE=MySQL;DB_CLOSE_DELAY=-1");
        dataSource.setUsername("sa");
        dataSource.setPassword("");
        JdbcTemplate jdbcTemplate = new JdbcTemplate(dataSource);
        jdbcTemplate.execute("drop table if exists php_suppressed_findings");
        service = new PhpFindingBaselineService(jdbcTemplate);
        service.ensureSchema();
        controller = new PhpSuppressionController(service);
    }

    @Test
    void suppressAndListRoundTrip() {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("projectId", 7);
        body.put("ruleCode", "php-ssrf");
        body.put("file", "app/a.php");
        body.put("line", 12);
        body.put("reason", "内网固定地址");
        body.put("suppressedBy", "alice");

        Map<String, Object> response = controller.suppress(body);
        assertEquals("CREATED", response.get("outcome"));
        assertEquals("php-ssrf|app/a.php|12", response.get("fingerprint"));

        Map<String, Object> list = controller.list(7L);
        assertEquals(1, ((java.util.List<?>) list.get("items")).size());
    }

    @Test
    void blankReasonRejected() {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("projectId", 7);
        body.put("ruleCode", "php-ssrf");
        body.put("reason", " ");
        assertThrows(IllegalArgumentException.class, () -> controller.suppress(body));
    }

    @Test
    void revokeRoundTrip() {
        service.suppress(7L, "php-ssrf", "app/a.php", 12, "原因", null);
        Long id = ((Number) service.listActive(7L).get(0).get("id")).longValue();
        assertEquals(Boolean.TRUE, controller.revoke(id).get("revoked"));
        assertEquals(Boolean.FALSE, controller.revoke(id).get("revoked"));
        assertTrue(service.listActive(7L).isEmpty());
    }
}
