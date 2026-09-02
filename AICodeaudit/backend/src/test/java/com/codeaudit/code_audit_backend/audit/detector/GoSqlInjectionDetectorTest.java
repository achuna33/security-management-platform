package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoSqlInjectionDetectorTest {

    private final GoSqlInjectionDetector detector = new GoSqlInjectionDetector();

    @Test
    void detectsGinQueryConcatenatedWithFmtSprintf() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"database/sql\"\n"
                + "  \"fmt\"\n"
                + "  \"github.com/gin-gonic/gin\"\n"
                + ")\n"
                + "func search(c *gin.Context, db *sql.DB) {\n"
                + "  name := c.Query(\"name\")\n"
                + "  sqlText := fmt.Sprintf(\"select * from users where name = '%s'\", name)\n"
                + "  db.Query(sqlText)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals("9", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
        assertEquals("handler.go", findings.get(0).getFile());
    }

    @Test
    void ignoresParameterizedDatabaseSqlQuery() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"database/sql\"\n"
                + "  \"net/http\"\n"
                + ")\n"
                + "func search(r *http.Request, db *sql.DB) {\n"
                + "  id := r.URL.Query().Get(\"id\")\n"
                + "  db.Query(\"select * from users where id = ?\", id)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsNetHttpFormValueConcat() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"database/sql\"\n"
                + "  \"net/http\"\n"
                + ")\n"
                + "func search(r *http.Request, db *sql.DB) {\n"
                + "  name := r.FormValue(\"name\")\n"
                + "  query := \"select * from users where name = '\" + name + \"'\"\n"
                + "  db.Query(query)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertFalse(findings.isEmpty());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals("8", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "func search(c *gin.Context, db *sql.DB) {\n"
                + "  name := c.Query(\"name\")\n"
                + "  sqlText := fmt.Sprintf(\"select * from users where name = '%s'\", name)\n"
                + "  db.Query(sqlText)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresDatabaseQueryCallAsAnHttpSource() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"database/sql\"\n"
                + "  \"fmt\"\n"
                + ")\n"
                + "func render(db *sql.DB) {\n"
                + "  rows, _ := db.Query(\"select * from users\")\n"
                + "  db.Query(fmt.Sprintf(\"rows=%v\", rows))\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresNonSqlFormattedTextStoredInQueryNamedVariable() {
        String code = "package demo\n"
                + "import (\n"
                + "  \"database/sql\"\n"
                + "  \"fmt\"\n"
                + ")\n"
                + "func render(c *gin.Context, db *sql.DB) {\n"
                + "  value := c.Query(\"value\")\n"
                + "  query := fmt.Sprintf(\"log=%s\", value)\n"
                + "  db.Query(query)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "handler.go");

        assertTrue(findings.isEmpty());
    }
}
