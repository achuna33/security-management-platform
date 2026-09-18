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

    // TT-22 regression tests

    @Test
    void laravelEscapeFunction_suppressesXss() {
        // e() is the Laravel HTML-escape helper — should not be reported as XSS
        String code = "<?php\n"
                + "$name = $request->input('name');\n"
                + "echo e($name);\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "app/Http/Controllers/FooController.php");

        assertTrue(findings.stream().noneMatch(f -> "XSS".equals(f.getType())),
                "e() is an HTML escape function; tainted output via e() must not be reported as XSS");
    }

    @Test
    void concatenationAssignment_propagatesTaint() {
        // $sql .= $input — the .= form must also propagate taint
        String code = "<?php\n"
                + "$input = $_GET['q'];\n"
                + "$sql = \"SELECT * FROM t WHERE name = '\";\n"
                + "$sql .= $input;\n"
                + "$sql .= \"'\";\n"
                + "mysqli_query($conn, $sql);\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "search.php");

        assertEquals(1, findings.size());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
    }

    @Test
    void crossFunctionScopeIsolation_noFalsePositive() {
        // $tainted only exists in funcA; funcB uses $tainted as a local variable name
        // but it is not tainted there — must not be reported
        String code = "<?php\n"
                + "function funcA() {\n"
                + "    $tainted = $_GET['x'];\n"
                + "    echo $tainted;\n"
                + "}\n"
                + "function funcB() {\n"
                + "    $tainted = 'safe_constant';\n"
                + "    echo $tainted;\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "scope.php");

        long xssCount = findings.stream().filter(f -> "XSS".equals(f.getType())).count();
        assertEquals(1, xssCount,
                "Only funcA's echo should be flagged; funcB uses $tainted as a safe local");
    }

    @Test
    void hashComment_strippedBeforeTaintAnalysis() {
        // The tainted assignment is inside a # comment — must not trigger a finding
        String code = "<?php\n"
                + "# $evil = $_GET['x'];\n"
                + "$safe = 'hello';\n"
                + "echo $safe;\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "php", "commented.php");

        assertTrue(findings.isEmpty(),
                "Taint source on a # comment line must not produce findings");
    }
}
