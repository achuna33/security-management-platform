package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 漏洞台账基准回测：application.properties 硬编码口令 / show-sql 泄露
 * 与占位符、密码策略键、非配置文件的抗误报。
 */
class ConfigHardcodedCredentialDetectorTest {

    private final ConfigHardcodedCredentialDetector detector = new ConfigHardcodedCredentialDetector();

    @Test
    void detectsHardcodedDatasourcePassword() {
        String properties = String.join("\n",
                "spring.datasource.url=jdbc:mysql://localhost:3306/vuln",
                "spring.datasource.username=root",
                "spring.datasource.password=Tc@2025!",
                "spring.jpa.hibernate.ddl-auto=update");
        List<VulnerabilityDTO> findings = detector.detect(properties, "properties", "application.properties");
        assertEquals(1, findings.size());
        assertEquals("HARDCODED_CREDENTIALS", findings.get(0).getType());
        assertEquals("3", findings.get(0).getLine());
    }

    @Test
    void detectsShowSqlInformationLeak() {
        String properties = "spring.jpa.show-sql=true\nserver.port=8080";
        List<VulnerabilityDTO> findings = detector.detect(properties, "properties", "application.properties");
        assertEquals(1, findings.size());
        assertEquals("INFORMATION_LEAK", findings.get(0).getType());
    }

    @Test
    void detectsYamlPassword() {
        String yaml = String.join("\n",
                "spring:",
                "  datasource:",
                "    url: jdbc:mysql://localhost:3306/app",
                "    password: Sup3rS3cret!");
        List<VulnerabilityDTO> findings = detector.detect(yaml, "yaml", "application.yml");
        assertEquals(1, findings.size());
        assertEquals("HARDCODED_CREDENTIALS", findings.get(0).getType());
    }

    @Test
    void placeholderValuesAndPolicyKeysAreIgnored() {
        String properties = String.join("\n",
                "spring.datasource.password=${DB_PASSWORD}",
                "app.password.policy=upper,digit,special",
                "app.password.min-length=8",
                "app.password-enabled=true",
                "app.token-url=https://example.com/token");
        List<VulnerabilityDTO> findings = detector.detect(properties, "properties", "application.properties");
        assertEquals(0, findings.size());
    }

    @Test
    void javaSourceIsIgnored() {
        String java = "String password = \"Tc@2025!\";";
        assertEquals(0, detector.detect(java, "java", "App.java").size());
    }
}
