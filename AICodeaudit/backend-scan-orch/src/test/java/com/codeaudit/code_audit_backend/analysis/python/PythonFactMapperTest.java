package com.codeaudit.code_audit_backend.analysis.python;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditWorkerFacts;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PythonFactMapperTest {
    @Test
    void nativeFactsSurviveProductionMappingAndSnapshotCombination() throws Exception {
        Map<String, Object> business = new HashMap<String, Object>(); business.put("schemaVersion", "python-fastapi-sqlalchemy-facts/1");
        Map<String, Object> facts = new HashMap<String, Object>(); facts.put("schemaVersion", "python-facts-v1"); facts.put("businessRelationFacts", business);
        Map<String, Object> envelope = new HashMap<String, Object>(); envelope.put("facts", facts); envelope.put("businessRelationFacts", business);
        AnalysisResult result = PythonFactMapper.toResult("python-run", PythonFactMapper.extractFacts(envelope));
        assertEquals(business, result.getBusinessRelationFacts());
        assertEquals(business, AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts()).get("businessRelationFacts"));
        envelope.put("businessRelationFacts", Collections.singletonMap("schemaVersion", "other/1"));
        assertThrows(java.io.IOException.class, () -> PythonFactMapper.extractFacts(envelope));
    }

    @Test
    void legacyFactsWithoutNativePayloadRemainCompatible() throws Exception {
        Map<String, Object> facts = new HashMap<String, Object>(); facts.put("schemaVersion", "python-facts-v1");
        AnalysisResult result = PythonFactMapper.toResult("legacy", PythonFactMapper.extractFacts(facts));
        assertNull(result.getBusinessRelationFacts()); assertEquals("PYTHON_SAST", result.getEngine());
    }

    @Test
    void sanitizedEvidenceIsKeptAsEvidenceOnlyRowsNotAsVulnerabilities() {
        // worker 把 verdict=SANITIZED 的行放在 facts.sanitizedEvidence（不进 findings）：平台口径是
        // 「负判定只落证据不落漏洞行」，这里必须读进来交给既有闸门，否则净化结论在平台侧被丢弃
        Map<String, Object> facts = new HashMap<String, Object>(); facts.put("schemaVersion", "python-facts-v1");
        Map<String, Object> proven = findingRow("python-sql-injection-raw-execute", "PROVEN", "code.py", 12);
        Map<String, Object> sanitized = findingRow("python-command-injection", "SANITIZED", "code.py", 20);
        java.util.List<Map<String, Object>> sanitizers = new java.util.ArrayList<Map<String, Object>>();
        Map<String, Object> shlexQuote = new HashMap<String, Object>();
        shlexQuote.put("name", "shlex.quote"); shlexQuote.put("line", 20);
        sanitizers.add(shlexQuote);
        sanitized.put("sanitizers", sanitizers);
        java.util.List<Map<String, Object>> trace = new java.util.ArrayList<Map<String, Object>>();
        for (String kind : new String[] {"source", "sanitizer", "sink"}) {
            Map<String, Object> step = new HashMap<String, Object>();
            step.put("kind", kind); step.put("file", "code.py"); step.put("line", 20);
            step.put("logicalId", "python:code.py#run"); step.put("expr", "os.system(cmd)");
            trace.add(step);
        }
        sanitized.put("trace", trace);
        facts.put("findings", Collections.singletonList(proven));
        facts.put("sanitizedEvidence", Collections.singletonList(sanitized));

        AnalysisResult result = PythonFactMapper.toResult("run", facts);

        assertEquals(2, result.getFindings().size());
        assertTrue(PythonFindingPersistenceService.persistVulnerabilityRow(result.getFindings().get(0)),
                "PROVEN 行落漏洞行");
        UnifiedFinding sanitizedFinding = result.getFindings().get(1);
        assertEquals(FindingVerdict.SANITIZED, sanitizedFinding.getProofStatus());
        assertFalse(PythonFindingPersistenceService.persistVulnerabilityRow(sanitizedFinding),
                "SANITIZED 只落证据，不得进漏洞台账");
        // sanitizer 对象形态取函数名；净化步进证据链
        assertEquals(Collections.singletonList("shlex.quote"), sanitizedFinding.getSanitizers());
        boolean hasSanitizerStep = false;
        for (EvidenceStep step : sanitizedFinding.getEvidence()) {
            if ("sanitizer".equals(step.getKind())) {
                hasSanitizerStep = true;
            }
        }
        assertTrue(hasSanitizerStep, "净化步应进证据链");
    }

    @Test
    void sanitizedRowWithoutVerdictStillCountsAsSanitized() {
        Map<String, Object> facts = new HashMap<String, Object>(); facts.put("schemaVersion", "python-facts-v1");
        Map<String, Object> row = findingRow("python-command-injection", null, "code.py", 3);
        facts.put("sanitizedEvidence", Collections.singletonList(row));

        AnalysisResult result = PythonFactMapper.toResult("run", facts);

        assertEquals(1, result.getFindings().size());
        assertEquals(FindingVerdict.SANITIZED, result.getFindings().get(0).getProofStatus());
    }

    private static Map<String, Object> findingRow(String ruleCode, String verdict, String file, int line) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("ruleCode", ruleCode); row.put("type", "T"); row.put("severity", "high");
        row.put("file", file); row.put("line", line);
        if (verdict != null) {
            row.put("verdict", verdict);
        }
        return row;
    }
}
