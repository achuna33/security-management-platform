package com.codeaudit.code_audit_backend.analysis.php;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PHP 规则种子完整性（M1.5：ruleName=ruleCode 与 worker findings 契约对齐）。
 */
class PhpSastRuleConfigMigrationTest {

    @Test
    void ruleNamesAreUniqueAndMatchP0Contracts() {
        List<String[]> rules = PhpSastRuleConfigMigration.PHP_RULES;
        assertTrue(rules.size() >= 10, "首批规则不少于 10 条");
        Set<String> names = new HashSet<String>();
        Set<String> allowedSeverities = new HashSet<String>(
                Arrays.asList("critical", "high", "medium", "low"));
        Set<String> allowedKinds = new HashSet<String>(Arrays.asList("TAINT", "PATTERN"));
        for (String[] rule : rules) {
            assertEquals(5, rule.length);
            // ruleName 与 worker TaintRules ruleCode 同源（§9.1：规则管理对 PHP 生效的前提）
            assertTrue(names.add(rule[0]), "规则名重复: " + rule[0]);
            assertTrue(allowedSeverities.contains(rule[1]), "非法 severity: " + rule[1]);
            assertTrue(allowedKinds.contains(rule[2]), "非法引擎种类: " + rule[2]);
            assertTrue(rule[3] != null && rule[3].matches("[A-Z][A-Z_]*[A-Z]"),
                    "非法漏洞类型码: " + rule[0] + " -> " + rule[3]);
            assertTrue(rule[4] != null && !rule[4].trim().isEmpty(), "pattern 摘要非空: " + rule[0]);
        }
        // P0 契约规则全部在种子清单（执行方案 §7.3）
        for (String p0 : Arrays.asList(
                "php-sql-injection-raw-query", "php-command-injection", "php-code-execution",
                "php-file-inclusion", "php-unserialize-tainted")) {
            assertTrue(names.contains(p0), "缺少 P0 规则: " + p0);
        }
    }

    /**
     * rule_type 漏洞类型码与 worker findings 的 type 字段同源
     * （TaintRules.php / TaintEngine.php），核心映射不可漂移。
     */
    @Test
    void vulnTypesStayAlignedWithWorkerFindingsContract() {
        Map<String, String> expected = new HashMap<String, String>();
        expected.put("php-sql-injection-raw-query", "SQL_INJECTION");
        expected.put("php-command-injection", "COMMAND_INJECTION");
        expected.put("php-code-execution", "CODE_EXECUTION");
        expected.put("php-file-inclusion", "FILE_INCLUSION");
        expected.put("php-unserialize-tainted", "UNSAFE_DESERIALIZATION");
        expected.put("php-xss-raw-output", "XSS");
        expected.put("php-path-traversal-read", "PATH_TRAVERSAL");
        expected.put("php-path-traversal-write", "ARBITRARY_FILE_WRITE");
        expected.put("php-ssrf", "SSRF");
        expected.put("php-xxe", "XXE");
        expected.put("php-weak-crypto", "INSECURE_ENCRYPTION");
        expected.put("php-hardcoded-secret", "HARDCODED_CREDENTIALS");
        expected.put("php-debug-enabled", "DEBUG_ENABLED");
        expected.put("php-thinkphp-invokefunction-rce", "FRAMEWORK_RCE");
        for (String[] rule : PhpSastRuleConfigMigration.PHP_RULES) {
            String want = expected.get(rule[0]);
            assertTrue(want != null, "缺少映射断言的规则: " + rule[0]);
            assertEquals(want, rule[3], "漏洞类型码与 worker 契约不一致: " + rule[0]);
        }
    }
}
