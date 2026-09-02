package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoCommandInjectionDetectorTest {

    private final GoCommandInjectionDetector detector = new GoCommandInjectionDetector();

    @Test
    void detectsShellCommandBuiltFromHttpInput() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"net/http\"\n"
                + "  \"os/exec\"\n"
                + ")\n"
                + "func ping(r *http.Request) {\n"
                + "  host := r.URL.Query().Get(\"host\")\n"
                + "  cmd := \"ping -c 1 \" + host\n"
                + "  exec.Command(\"sh\", \"-c\", cmd).Run()\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("COMMAND_INJECTION", findings.get(0).getType());
        assertEquals("9", findings.get(0).getLine());
        assertEquals("ping", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsUserControlledExecutable() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"github.com/gin-gonic/gin\"\n"
                + "  \"os/exec\"\n"
                + ")\n"
                + "func run(c *gin.Context) {\n"
                + "  command := c.Query(\"cmd\")\n"
                + "  exec.Command(command).Run()\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("COMMAND_INJECTION", findings.get(0).getType());
        assertEquals("run", findings.get(0).getMethodName());
    }

    @Test
    void ignoresFixedExecutableWithPlainArgument() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"net/http\"\n"
                + "  \"os/exec\"\n"
                + ")\n"
                + "func ping(r *http.Request) {\n"
                + "  host := r.URL.Query().Get(\"host\")\n"
                + "  exec.Command(\"ping\", \"-c\", \"1\", host).Run()\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "func run(c *gin.Context) {\n"
                + "  command := c.Query(\"cmd\")\n"
                + "  exec.Command(command).Run()\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertTrue(findings.isEmpty());
    }
}
