package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoInsecureTlsDetectorTest {

    private final GoInsecureTlsDetector detector = new GoInsecureTlsDetector();

    @Test
    void detectsInsecureSkipVerifyInTlsConfigLiteral() {
        String code = "package demo\n"
                + "import \"crypto/tls\"\n"
                + "func client() {\n"
                + "  cfg := &tls.Config{\n"
                + "    InsecureSkipVerify: true,\n"
                + "  }\n"
                + "  _ = cfg\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "client.go");

        assertFalse(findings.isEmpty());
        assertEquals("INSECURE_TLS_CONFIG", findings.get(0).getType());
        assertEquals("5", findings.get(0).getLine());
        assertEquals("client", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsDirectFieldAssignment() {
        String code = "package demo\n"
                + "import \"crypto/tls\"\n"
                + "func configure(cfg *tls.Config) {\n"
                + "  cfg.InsecureSkipVerify = true\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "client.go");

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void ignoresFalseValueCommentsAndStrings() {
        String code = "package demo\n"
                + "func configure() {\n"
                + "  text := \"InsecureSkipVerify: true\"\n"
                + "  _ = text\n"
                + "  // InsecureSkipVerify: true\n"
                + "  cfg := struct{ InsecureSkipVerify bool }{InsecureSkipVerify: false}\n"
                + "  _ = cfg\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "client.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "cfg.InsecureSkipVerify = true\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Client.java");

        assertTrue(findings.isEmpty());
    }
}
