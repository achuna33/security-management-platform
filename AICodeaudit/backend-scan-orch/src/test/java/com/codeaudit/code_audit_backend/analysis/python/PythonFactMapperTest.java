package com.codeaudit.code_audit_backend.analysis.python;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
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
}
