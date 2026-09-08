package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiMemFindingParserTest {

    @Test
    void parsesFencedFindingsJson() {
        String raw = "```json\n{\"findings\":[{"
                + "\"title\":\"缺少对象鉴权\","
                + "\"type\":\"IDOR\","
                + "\"severity\":\"HIGH\","
                + "\"file\":\"UserController.java\","
                + "\"line\":41,"
                + "\"methodName\":\"delete\","
                + "\"description\":\"按 id 删除未校验归属\","
                + "\"proofStatus\":\"CANDIDATE\","
                + "\"confidence\":0.7"
                + "}]}\n```";
        List<UnifiedFinding> findings = AiMemFindingParser.parse(raw, 10);
        assertEquals(1, findings.size());
        assertEquals("IDOR", findings.get(0).getType());
        assertEquals("UserController.java", findings.get(0).getFile());
        assertEquals(Integer.valueOf(41), findings.get(0).getLine());
        assertEquals(FindingVerdict.CANDIDATE, findings.get(0).getProofStatus());
    }

    @Test
    void mapsAuthWordsToAccessControl() {
        List<UnifiedFinding> findings = AiMemFindingParser.parse(
                "{\"findings\":[{\"title\":\"permitAll\",\"type\":\"权限绕过\",\"file\":\"SecurityConfig.java\"}]}",
                5);
        assertEquals("ACCESS_CONTROL", findings.get(0).getType());
        assertTrue(findings.get(0).getTitle().contains("permitAll"));
    }
}
