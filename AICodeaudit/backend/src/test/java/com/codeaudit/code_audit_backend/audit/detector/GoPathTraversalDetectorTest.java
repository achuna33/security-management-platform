package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoPathTraversalDetectorTest {

    private final GoPathTraversalDetector detector = new GoPathTraversalDetector();

    @Test
    void detectsOsReadFileFromQueryParam() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"net/http\"\n"
                + "  \"os\"\n"
                + ")\n"
                + "func download(r *http.Request) {\n"
                + "  name := r.URL.Query().Get(\"file\")\n"
                + "  path := \"./uploads/\" + name\n"
                + "  os.ReadFile(path)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("PATH_TRAVERSAL", findings.get(0).getType());
        assertEquals("9", findings.get(0).getLine());
        assertEquals("download", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsHttpServeFileFromGinParam() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"net/http\"\n"
                + "  \"github.com/gin-gonic/gin\"\n"
                + ")\n"
                + "func asset(c *gin.Context, w http.ResponseWriter, r *http.Request) {\n"
                + "  file := c.Param(\"name\")\n"
                + "  http.ServeFile(w, r, file)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("PATH_TRAVERSAL", findings.get(0).getType());
        assertEquals("asset", findings.get(0).getMethodName());
    }

    @Test
    void ignoresFilepathBaseSanitizedName() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"net/http\"\n"
                + "  \"os\"\n"
                + "  \"path/filepath\"\n"
                + ")\n"
                + "func download(r *http.Request) {\n"
                + "  name := r.URL.Query().Get(\"file\")\n"
                + "  safe := filepath.Base(name)\n"
                + "  os.ReadFile(\"./uploads/\" + safe)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "func download(r *http.Request) {\n"
                + "  name := r.URL.Query().Get(\"file\")\n"
                + "  os.ReadFile(name)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertTrue(findings.isEmpty());
    }
}
