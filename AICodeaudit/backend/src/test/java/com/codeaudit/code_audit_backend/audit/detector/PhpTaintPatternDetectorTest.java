package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PhpTaintPatternDetectorTest {

    private final PhpTaintPatternDetector detector = new PhpTaintPatternDetector();

    @Test
    void detectsLaravelRawSqlInjection() {
        String code = "<?php\n"
                + "$id = $request->input('id');\n"
                + "$sql = \"select * from users where id = \" . $id;\n"
                + "DB::select($sql);\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "app/Http/Controllers/UserController.php");

        assertEquals(1, findings.size());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void keepsHtmlEscapeInvalidForSqlContext() {
        String code = "<?php\n"
                + "$id = htmlspecialchars($_GET['id']);\n"
                + "$sql = \"select * from users where id = '\" . $id . \"'\";\n"
                + "mysqli_query($conn, $sql);\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "index.php");

        assertEquals(1, findings.size());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
    }

    @Test
    void skipsStrongNumericSanitizerForSql() {
        String code = "<?php\n"
                + "$id = intval($_GET['id']);\n"
                + "$sql = \"select * from users where id = \" . $id;\n"
                + "mysqli_query($conn, $sql);\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "index.php");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsPdoPreparedStatement() {
        String code = "<?php\n"
                + "$id = $_GET['id'];\n"
                + "$stmt = $pdo->prepare('select * from users where id = ?');\n"
                + "$stmt->bindParam(1, $id);\n"
                + "$stmt->execute();\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "index.php");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsCommandInjection() {
        String code = "<?php\n"
                + "$cmd = input('cmd');\n"
                + "system($cmd);\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "app/controller/Index.php");

        assertEquals(1, findings.size());
        assertEquals("COMMAND_INJECTION", findings.get(0).getType());
    }
}
