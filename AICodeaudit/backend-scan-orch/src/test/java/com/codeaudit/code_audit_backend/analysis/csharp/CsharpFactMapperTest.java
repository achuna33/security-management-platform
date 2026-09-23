package com.codeaudit.code_audit_backend.analysis.csharp;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpFactMapperTest {

    @Test
    void mergesAspFindingsAndLeavesCallGraphEmpty() {
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("schemaVersion", "csharp-facts-v1");
        Map<String, Object> finding = new HashMap<String, Object>();
        finding.put("ruleCode", "csharp-xss");
        finding.put("type", "XSS");
        finding.put("verdict", "CANDIDATE");
        finding.put("file", "Home.cs");
        finding.put("line", Integer.valueOf(10));
        Map<String, Object> asp = new HashMap<String, Object>();
        asp.put("ruleCode", "asp-xss");
        asp.put("type", "XSS");
        asp.put("verdict", "CANDIDATE");
        asp.put("file", "default.asp");
        asp.put("line", Integer.valueOf(3));
        facts.put("findings", Collections.singletonList(finding));
        facts.put("aspFindings", Collections.singletonList(asp));

        AnalysisResult result = CsharpFactMapper.toResult("run-1", facts);
        assertEquals(2, result.getFindings().size());
        assertEquals(FindingVerdict.CANDIDATE, result.getFindings().get(0).getProofStatus());
        assertEquals("asp-xss", result.getFindings().get(1).getRuleCode());
        assertTrue(result.getCallGraph() == null || result.getCallGraph().isEmpty());
    }

    @Test
    void doesNotDoubleCountAspFindingsAlreadyCopiedIntoFindings() {
        Map<String, Object> asp = new HashMap<String, Object>();
        asp.put("ruleCode", "asp-sql-injection");
        asp.put("type", "SQL_INJECTION");
        asp.put("verdict", "CANDIDATE");
        asp.put("file", "login.asp");
        asp.put("line", Integer.valueOf(7));
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("schemaVersion", "csharp-facts-v1");
        // Same shape as ClassicAspAnalyzer: AddAspFinding then copy into findings.
        facts.put("aspFindings", Collections.singletonList(asp));
        facts.put("findings", Collections.singletonList(asp));

        AnalysisResult result = CsharpFactMapper.toResult("run-asp", facts);
        assertEquals(1, result.getFindings().size());
        assertEquals("asp-sql-injection", result.getFindings().get(0).getRuleCode());
        assertEquals(Integer.valueOf(7), result.getFindings().get(0).getLine());
    }

    @Test
    void extractFactsPrefersNestedFactsEnvelope() {
        Map<String, Object> inner = new HashMap<String, Object>();
        inner.put("schemaVersion", "csharp-facts-v1");
        inner.put("findings", Arrays.asList());
        Map<String, Object> envelope = new HashMap<String, Object>();
        envelope.put("facts", inner);
        assertEquals("csharp-facts-v1", CsharpFactMapper.extractFacts(envelope).get("schemaVersion"));
    }

    @Test
    void copiesScoreBreakdownAndOmitsInventedBasePercent() {
        Map<String, Object> breakdown = new HashMap<String, Object>();
        breakdown.put("formula", "staticVerdict");
        breakdown.put("score", Double.valueOf(0.45d));
        Map<String, Object> finding = new HashMap<String, Object>();
        finding.put("ruleCode", "csharp-xss");
        finding.put("type", "XSS");
        finding.put("verdict", "CANDIDATE");
        finding.put("confidence", Double.valueOf(0.45d));
        finding.put("file", "Home.cs");
        finding.put("line", Integer.valueOf(10));
        finding.put("scoreBreakdown", breakdown);
        finding.put("sourceKind", "UNKNOWN");
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("findings", Collections.singletonList(finding));

        AnalysisResult result = CsharpFactMapper.toResult("run-bd", facts);
        assertEquals("staticVerdict", result.getFindings().get(0).getScoreBreakdown().get("formula"));
        assertEquals("UNKNOWN", result.getFindings().get(0).getScoreBreakdown().get("sourceKind"));
        assertEquals(0.45d, result.getFindings().get(0).getConfidenceScore(), 0.0001d);
        assertTrue(!result.getFindings().get(0).getScoreBreakdown().containsKey("basePercent"));
    }
}
