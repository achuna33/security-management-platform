package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * M4 误报基线（suppress/baseline）单测：H2 MySQL 模式真库行为。
 */
class PhpFindingBaselineServiceTest {

    private PhpFindingBaselineService service;

    @BeforeEach
    void setUp() {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setDriverClassName("org.h2.Driver");
        dataSource.setUrl("jdbc:h2:mem:php_baseline_" + System.nanoTime()
                + ";MODE=MySQL;DB_CLOSE_DELAY=-1");
        dataSource.setUsername("sa");
        dataSource.setPassword("");
        JdbcTemplate jdbcTemplate = new JdbcTemplate(dataSource);
        jdbcTemplate.execute("drop table if exists php_suppressed_findings");
        service = new PhpFindingBaselineService(jdbcTemplate);
        service.ensureSchema();
    }

    @Test
    void suppressRequiresReason() {
        assertThrows(IllegalArgumentException.class,
                () -> service.suppress(7L, "php-ssrf", "a.php", 3, "  ", "ops"));
        assertThrows(IllegalArgumentException.class,
                () -> service.suppress(null, "php-ssrf", "a.php", 3, "原因", "ops"));
    }

    @Test
    void suppressIsIdempotentAndListable() {
        assertEquals(PhpFindingBaselineService.SuppressOutcome.CREATED,
                service.suppress(7L, "php-ssrf", "app/a.php", 12, "内网固定地址，运营确认", "alice"));
        assertEquals(PhpFindingBaselineService.SuppressOutcome.UPDATED,
                service.suppress(7L, "php-ssrf", "app/a.php", 12, "更新原因", "bob"));

        List<Map<String, Object>> items = service.listActive(7L);
        assertEquals(1, items.size());
        assertEquals("php-ssrf|app/a.php|12", items.get(0).get("fingerprint"));
        assertEquals("更新原因", items.get(0).get("reason"));
        assertEquals("bob", items.get(0).get("suppressedBy"));
    }

    @Test
    void fingerprintIsProjectScoped() {
        service.suppress(7L, "php-ssrf", "app/a.php", 12, "原因", null);
        assertTrue(service.listActive(8L).isEmpty(), "基线按项目隔离");
    }

    @Test
    void filterSuppressesMatchingFindingsOnly() {
        service.suppress(7L, "php-ssrf", "app/a.php", 12, "原因", null);
        List<UnifiedFinding> findings = Arrays.asList(
                finding("php-ssrf", "app/a.php", 12),
                finding("php-ssrf", "app/a.php", 13),   // 同文件不同行：不误伤
                finding("php-xss-raw-output", "app/a.php", 12)); // 同位置不同规则：不误伤

        PhpFindingBaselineService.BaselineFilterResult result = service.filterFindings(7L, findings);
        assertEquals(2, result.getKept().size());
        assertEquals(1, result.getSuppressedCount());
        assertEquals("php-ssrf", result.getKept().get(0).getRuleCode());
        assertEquals("php-xss-raw-output", result.getKept().get(1).getRuleCode());
    }

    @Test
    void revokeRestoresReporting() {
        service.suppress(7L, "php-ssrf", "app/a.php", 12, "原因", null);
        Number id = (Number) service.listActive(7L).get(0).get("id");

        assertTrue(service.revoke(id.longValue()));
        assertTrue(service.listActive(7L).isEmpty(), "撤销后基线失效");
        assertFalse(service.revoke(id.longValue()), "重复撤销幂等返回 false");

        PhpFindingBaselineService.BaselineFilterResult result = service.filterFindings(7L,
                Arrays.asList(finding("php-ssrf", "app/a.php", 12)));
        assertEquals(1, result.getKept().size());
        assertEquals(0, result.getSuppressedCount(), "撤销后恢复报警");
    }

    @Test
    void revokedRowRevivedOnReSuppress() {
        service.suppress(7L, "php-ssrf", "app/a.php", 12, "第一次", null);
        Number id = (Number) service.listActive(7L).get(0).get("id");
        service.revoke(id.longValue());

        assertEquals(PhpFindingBaselineService.SuppressOutcome.UPDATED,
                service.suppress(7L, "php-ssrf", "app/a.php", 12, "复活原因", null));
        assertEquals(1, service.listActive(7L).size(), "同指纹复活而非新行");
    }

    @Test
    void nullProjectFiltersNothing() {
        List<UnifiedFinding> findings = Arrays.asList(finding("php-ssrf", "a.php", 1));
        assertEquals(1, service.filterFindings(null, findings).getKept().size());
    }

    private static UnifiedFinding finding(String ruleCode, String file, int line) {
        return UnifiedFinding.builder()
                .ruleCode(ruleCode)
                .type("SSRF")
                .severity("high")
                .file(file)
                .line(line)
                .proofStatus(FindingVerdict.PROVEN)
                .build();
    }
}
