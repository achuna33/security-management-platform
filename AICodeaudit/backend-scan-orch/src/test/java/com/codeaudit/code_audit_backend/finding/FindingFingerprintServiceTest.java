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

    // 双规则组重复落库修复回归：CPG 组（file=类名，DEFAULT-* 规则）与行级组（file=路径，
    // java-* 规则）对同一 sink 的输出——宽松位置签名（基名+锚+类型）必须等价，
    // 供 mergeTask 二级兜底关联为同一台账条目。
    @Test
    void relaxedLocationSignatureEquatesClassNameAndJavaPath() {
        Vulnerability cpgRow = new Vulnerability();
        cpgRow.setFile("StrutsCmdiVuln");
        cpgRow.setMethodName("execute");
        cpgRow.setType("COMMAND_INJECTION");
        cpgRow.setSlink("DEFAULT-108");

        Vulnerability lineRow = new Vulnerability();
        lineRow.setFile("src/main/java/StrutsCmdiVuln.java");
        lineRow.setMethodName("execute");
        lineRow.setType("COMMAND_INJECTION");
        lineRow.setSlink("java-command-injection");

        String cpgSignature = service.sastRelaxedLocationSignature(80L, cpgRow);
        String lineSignature = service.sastRelaxedLocationSignature(80L, lineRow);
        assertEquals(cpgSignature, lineSignature, "类名 file 与路径 file 的同一 sink 应有相同宽松签名");
        assertEquals("locx|80|StrutsCmdiVuln|method:execute|COMMAND_INJECTION", cpgSignature);

        // 存量指纹也能解析出等价宽松签名（v3 指纹 → locx）
        String v3Fingerprint = service.sastFingerprintV3(80L, lineRow);
        assertEquals(cpgSignature, service.relaxedSignatureOfFingerprint(v3Fingerprint),
                "v3 指纹解析出的宽松签名应与 CPG 行宽松签名一致");
    }

    @Test
    void relaxedSignatureRejectsDifferentFileOrMethod() {
        Vulnerability a = new Vulnerability();
        a.setFile("UserController");
        a.setMethodName("find");
        a.setType("SQL_INJECTION");
        Vulnerability b = new Vulnerability();
        b.setFile("admin/UserController.java");
        b.setMethodName("delete");
        b.setType("SQL_INJECTION");
        assertNotEquals(service.sastRelaxedLocationSignature(1L, a),
                service.sastRelaxedLocationSignature(1L, b), "不同方法锚不得宽松等价");
    }
}
