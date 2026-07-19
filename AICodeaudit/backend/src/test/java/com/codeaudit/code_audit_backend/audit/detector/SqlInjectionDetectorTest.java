package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SqlInjectionDetectorTest {
    private final SqlInjectionDetector detector = new SqlInjectionDetector();

    @Test
    void detectsJavaRequestParameterConcatenatedIntoSql() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
        assertEquals("demo/Demo.java", findings.get(0).getFile());
    }

    @Test
    void tracksTaintThroughStringBuilderAppend() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    StringBuilder sb = new StringBuilder(\"select * from users where id=\");\n"
                + "    sb.append(id);\n"
                + "    String sql = sb.toString();\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("search", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void ignoresUntaintedSqlConcatenation() {
        String code = "public class Demo {\n"
                + "  public void search() {\n"
                + "    String id = \"1\";\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsRequestParamConcatenatedIntoSimulatedSql() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "import org.springframework.web.bind.annotation.RequestParam;\n"
                + "public class SqlDataController {\n"
                + "  @GetMapping(\"/search\")\n"
                + "  public void search(@RequestParam String keyword) {\n"
                + "    String simulatedSql = \"SELECT id, name, email, role FROM users WHERE name LIKE '%\" + keyword + \"%\'\";\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/SqlDataController.java");

        assertFalse(findings.isEmpty());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals("6", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
    }

    @Test
    void detectsLoginSqlBuiltFromAnnotatedParametersWithTernaryFallback() {
        String code = "import org.springframework.web.bind.annotation.PostMapping;\n"
                + "import org.springframework.web.bind.annotation.RequestParam;\n"
                + "public class LoginController {\n"
                + "  @PostMapping(\"/login\")\n"
                + "  public void login(@RequestParam String username, @RequestParam String password) {\n"
                + "    String simulatedSql = \"SELECT * FROM users WHERE username='\" + (username != null ? username : \"\") + \"' AND password='\" + (password != null ? password : \"\") + \"'\";\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/LoginController.java");

        assertFalse(findings.isEmpty());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals("6", findings.get(0).getLine());
        assertEquals("login", findings.get(0).getMethodName());
    }

    @Test
    void detectsJavaScriptTemplateSqlWithRequestData() {
        String code = "const name = req.query.name;\n"
                + "db.query(`select * from users where name = '${name}'`);";

        List<VulnerabilityDTO> findings = detector.detect(code, "javascript");

        assertFalse(findings.isEmpty());
        assertEquals("2", findings.get(0).getLine());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void ignoresParameterizedQueries() {
        String code = "String id = request.getParameter(\"id\");\n"
                + "PreparedStatement ps = conn.prepareStatement(\"select * from users where id = ?\");\n"
                + "ps.setString(1, id);";

        List<VulnerabilityDTO> findings = detector.detect(code, "java");

        assertTrue(findings.isEmpty());
    }
}
