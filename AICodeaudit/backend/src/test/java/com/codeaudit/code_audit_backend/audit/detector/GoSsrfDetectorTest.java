package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoSsrfDetectorTest {

    private final GoSsrfDetector detector = new GoSsrfDetector();

    @Test
    void detectsHttpGetFromQueryParam() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"net/http\"\n"
                + ")\n"
                + "func proxy(r *http.Request) {\n"
                + "  target := r.URL.Query().Get(\"url\")\n"
                + "  http.Get(target)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("SSRF", findings.get(0).getType());
        assertEquals("7", findings.get(0).getLine());
        assertEquals("proxy", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsNewRequestThenClientDo() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"net/http\"\n"
                + "  \"github.com/gin-gonic/gin\"\n"
                + ")\n"
                + "func fetch(c *gin.Context, client *http.Client) {\n"
                + "  url := c.Query(\"url\")\n"
                + "  req, _ := http.NewRequest(\"GET\", url, nil)\n"
                + "  client.Do(req)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("SSRF", findings.get(0).getType());
        assertEquals("8", findings.get(0).getLine());
        assertEquals("fetch", findings.get(0).getMethodName());
    }

    @Test
    void ignoresFixedOutboundUrl() {
        String code = "package demo\n"
                + "import \"net/http\"\n"
                + "func health() {\n"
                + "  http.Get(\"https://api.example.com/health\")\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "func proxy(r *http.Request) {\n"
                + "  target := r.URL.Query().Get(\"url\")\n"
                + "  http.Get(target)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertTrue(findings.isEmpty());
    }
}
