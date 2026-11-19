package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class NodeFactMapperTest {

    @Test
    void sourceBoundBusinessFactsSurviveProductionResultMappingAndSnapshotCombination() throws Exception {
        Map<String, Object> business = new HashMap<String, Object>(); business.put("schemaVersion", "node-express-prisma-facts/1");
        Map<String, Object> facts = new HashMap<String, Object>(); facts.put("schemaVersion", "node-facts-v1"); facts.put("businessRelationFacts", business);
        Map<String, Object> envelope = new HashMap<String, Object>(); envelope.put("facts", facts);
        AnalysisResult result = NodeFactMapper.toResult("node-run", NodeFactMapper.extractFacts(envelope));
        assertEquals(business, result.getBusinessRelationFacts());
        assertEquals(business, com.codeaudit.code_audit_backend.audit.ai.evidence.AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts()).get("businessRelationFacts"));
        envelope.put("businessRelationFacts", Collections.singletonMap("schemaVersion", "different/1"));
        assertThrows(java.io.IOException.class, () -> NodeFactMapper.extractFacts(envelope));
    }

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
