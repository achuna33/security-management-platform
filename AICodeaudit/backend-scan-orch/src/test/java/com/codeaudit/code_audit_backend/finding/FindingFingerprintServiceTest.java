package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** TODO-089：v3 位置指纹（ruleCode 锚）格式、行号稳定性与三候选兼容回归。 */
class FindingFingerprintServiceTest {

    private final FindingFingerprintService service = new FindingFingerprintService();

    private Vulnerability vuln(String line, String methodName) {
        Vulnerability v = new Vulnerability();
        v.setFile("BOOT-INF/classes/com/example/Main.java");
        v.setLine(line);
        v.setMethodName(methodName);
        v.setType("sql_injection");
        v.setSlink("rule-sql");
        return v;
    }

    @Test
    void v3UsesRuleCodeAnchorAndNormalizesPathAndType() {
        String fp = service.sastFingerprintV3(7L, vuln("42", "query"));
        assertEquals("sast|v3|7|com/example/Main.java|method:query|SQL_INJECTION|rule-sql", fp);
    }

    @Test
    void lineOnlyChangeKeepsV3Stable() {
        assertEquals(
                service.sastFingerprintV3(7L, vuln("42", "query")),
                service.sastFingerprintV3(7L, vuln("99", "query")));
    }

    @Test
    void methodRenameChangesFingerprint() {
        assertNotEquals(
                service.sastFingerprintV3(7L, vuln("42", "query")),
                service.sastFingerprintV3(7L, vuln("42", "queryV2")));
    }

    @Test
    void candidatesContainV3V2AndLegacyWithoutDuplicates() {
        List<String> candidates = service.sastFingerprintCandidates(7L, vuln("42", "query"));
        assertEquals(3, candidates.size());
        assertTrue(candidates.get(0).startsWith("sast|v3|"));
        assertTrue(candidates.get(1).startsWith("sast|v2|"));
        assertTrue(candidates.get(2).startsWith("sast|7|"));
    }
}
