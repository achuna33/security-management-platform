package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SimpleAuditEngineSqlInjectionTest {

    @Test
    void defaultArtifactRulesIncludeEnhancedSqlInjectionDetector() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String name = request.getParameter(\"name\");\n"
                + "    String sql = \"select * from users where name='\" + name + \"'\";\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = new SimpleAuditEngine()
                .auditArtifactSecurityRules(code, "java", "demo/Demo.java");

        assertEquals(1, findings.size());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
    }
}
