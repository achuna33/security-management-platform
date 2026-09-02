package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoHardcodedCredentialDetectorTest {

    private final GoHardcodedCredentialDetector detector = new GoHardcodedCredentialDetector();

    @Test
    void detectsHardcodedPasswordAssignment() {
        String code = "package demo\n"
                + "func login() {\n"
                + "  dbPassword := \"prod-db-password-2026\"\n"
                + "  _ = dbPassword\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "config.go");

        assertFalse(findings.isEmpty());
        assertEquals("HARDCODED_CREDENTIALS", findings.get(0).getType());
        assertEquals("3", findings.get(0).getLine());
        assertEquals("login", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsHardcodedConfigField() {
        String code = "package demo\n"
                + "type Config struct { ApiToken string }\n"
                + "func config() Config {\n"
                + "  return Config{ApiToken: \"ghp_1234567890abcdef\"}\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "config.go");

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsKnownCloudAccessKeyValue() {
        String code = "package demo\n"
                + "const publicId = \"AKIAIOSFODNN7EXAMPLE\"\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "config.go");

        assertFalse(findings.isEmpty());
        assertEquals("2", findings.get(0).getLine());
    }

    @Test
    void ignoresEnvLookupPlaceholderCommentsAndImports() {
        String code = "package demo\n"
                + "import \"github.com/example/token\"\n"
                + "func config() {\n"
                + "  token := os.Getenv(\"API_TOKEN\")\n"
                + "  password := \"change_me\"\n"
                + "  // apiToken := \"ghp_real-looking-secret\"\n"
                + "  _ = token\n"
                + "  _ = password\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "config.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "password := \"prod-db-password-2026\"\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Config.java");

        assertTrue(findings.isEmpty());
    }
}
