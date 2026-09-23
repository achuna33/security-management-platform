package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class NodeFactMapperTest {

    @Test
    void copiesStaticScoreBreakdownWithoutBasePercent() {
        Map<String, Object> breakdown = new HashMap<String, Object>();
        breakdown.put("formula", "staticVerdict");
        breakdown.put("score", Double.valueOf(0.45d));
        Map<String, Object> finding = new HashMap<String, Object>();
        finding.put("ruleCode", "js-command-injection");
        finding.put("type", "COMMAND_INJECTION");
        finding.put("verdict", "CANDIDATE");
        finding.put("confidence", Double.valueOf(0.45d));
        finding.put("file", "app.js");
        finding.put("line", Integer.valueOf(4));
        finding.put("scoreBreakdown", breakdown);
        finding.put("sourceKind", "WEB_REQUEST");
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("findings", Collections.singletonList(finding));

        AnalysisResult result = NodeFactMapper.toResult("run-node", facts);
        assertEquals(FindingVerdict.CANDIDATE, result.getFindings().get(0).getProofStatus());
        assertEquals(0.45d, result.getFindings().get(0).getConfidenceScore(), 0.0001d);
        assertEquals("staticVerdict", result.getFindings().get(0).getScoreBreakdown().get("formula"));
        assertEquals("WEB_REQUEST", result.getFindings().get(0).getScoreBreakdown().get("sourceKind"));
        assertFalse(result.getFindings().get(0).getScoreBreakdown().containsKey("basePercent"));
    }
}
