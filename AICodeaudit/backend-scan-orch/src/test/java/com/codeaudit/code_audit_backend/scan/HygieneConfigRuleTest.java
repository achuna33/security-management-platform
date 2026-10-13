package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T6 配置卫生规则：actuator 敏感端点暴露、管理控制台弱口令、配置明文密钥——
 * 样例取自 JeecgBoot application-dev.yml 真实片段（Druid 123456 / signatureSecret / metrics,httptrace）。
 */
class HygieneConfigRuleTest {

    @TempDir
    Path tempDir;

    private HygieneRuleScanService newService() {
        HygieneRuleScanService service = new HygieneRuleScanService();
        ReflectionTestUtils.setField(service, "hygieneRulesEnabled", true);
        return service;
    }

    /** jeecg application-dev.yml 关键片段（原样摘录）。 */
    private static final String JEECG_DEV_YML = ""
            + "management:\n"
            + "  endpoints:\n"
            + "    web:\n"
            + "      exposure:\n"
            + "        include: metrics,httptrace\n"
            + "spring:\n"
            + "  datasource:\n"
            + "    druid:\n"
            + "      stat-view-servlet:\n"
            + "        loginUsername: admin\n"
            + "        loginPassword: 123456\n"
            + "jeecg:\n"
            + "  signatureSecret: dd05f1c54d63749eda95f9fa6d49v442a\n"
            + "  xxljob:\n"
            + "    accessToken: default_token\n";

    @Test
    void detectsJeecgConfigExposure() throws Exception {
        Path f = tempDir.resolve("application-dev.yml");
        Files.write(f, JEECG_DEV_YML.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        HygieneRuleScanService.HygieneScanResult result = newService().scan(tempDir, 69L);
        Map<String, List<VulnerabilityDTO>> byRule = result.findings.stream()
                .collect(Collectors.groupingBy(v -> fingerprintRule(v.getFindingFingerprint())));

        assertTrue(byRule.containsKey("hygiene-actuator-endpoint-exposure"),
                "metrics,httptrace 暴露应命中（httptrace 可读会话凭据）: " + byRule.keySet());
        assertTrue(byRule.containsKey("hygiene-weak-console-credential"),
                "Druid loginPassword=123456 与 xxl-job default_token 应命中: " + byRule.keySet());
        assertTrue(byRule.containsKey("hygiene-config-plain-secret"),
                "signatureSecret 明文应命中: " + byRule.keySet());
        assertEquals(1, byRule.get("hygiene-weak-console-credential").size(),
                "同文件同类规则合并为一条 finding（设计行为）");
        assertTrue(byRule.get("hygiene-weak-console-credential").get(0).getDescription().contains("2 处命中"),
                "druid 密码 + xxl-job token 两处命中计数进描述");
        assertEquals("WEAK_CREDENTIAL", byRule.get("hygiene-weak-console-credential").get(0).getType());
    }

    @Test
    void safeConfigsAreNotFlagged() throws Exception {
        String safe = ""
                + "management:\n"
                + "  endpoints:\n"
                + "    web:\n"
                + "      exposure:\n"
                + "        include: health,info\n"
                + "spring:\n"
                + "  datasource:\n"
                + "    password: ${DB_PASSWORD}\n"
                + "myapp:\n"
                + "  secret: ${MYAPP_SECRET}\n"
                + "  token: changeme\n";
        Path f = tempDir.resolve("application.yml");
        Files.write(f, safe.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        HygieneRuleScanService.HygieneScanResult result = newService().scan(tempDir, 1L);
        List<String> rules = result.findings.stream()
                .map(v -> fingerprintRule(v.getFindingFingerprint()))
                .collect(Collectors.toList());
        assertFalse(rules.contains("hygiene-actuator-endpoint-exposure"), "health,info 是安全暴露");
        assertFalse(rules.contains("hygiene-config-plain-secret"),
                "${} 引用与 changeme 占位符不报: " + rules);
    }

    @Test
    void plainSecretValueHeuristics() {
        assertTrue(HygieneRuleScanService.isPlainSecretValue("dd05f1c54d63749eda95f9fa6d49v442a"));
        assertTrue(HygieneRuleScanService.isPlainSecretValue("\"sk-live-abcdef123456\""));
        assertFalse(HygieneRuleScanService.isPlainSecretValue("${DB_SECRET}"), "引用不报");
        assertFalse(HygieneRuleScanService.isPlainSecretValue("changeme"), "占位不报");
        assertFalse(HygieneRuleScanService.isPlainSecretValue("12345678"), "纯数字不报");
        assertFalse(HygieneRuleScanService.isPlainSecretValue("true"), "布尔不报");
        assertFalse(HygieneRuleScanService.isPlainSecretValue("short"), "过短不报");
    }

    private static String fingerprintRule(String fingerprint) {
        // hygiene|v1|ruleCode|file|line
        String[] parts = fingerprint == null ? new String[0] : fingerprint.split("\\|");
        return parts.length >= 3 ? parts[2] : String.valueOf(fingerprint);
    }
}
