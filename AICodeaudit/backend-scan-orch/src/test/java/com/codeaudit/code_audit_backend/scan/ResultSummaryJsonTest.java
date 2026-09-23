package com.codeaudit.code_audit_backend.scan;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.StringJoiner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResultSummaryJsonTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void stripTopLevelKeyRemovesEngineResultWithoutParsingFindings() throws Exception {
        String json = "{\"ruleGroupCount\":2,\"engineResult\":{\"1\":[{\"m\":\"x\"}]},\"totalVulnerabilities\":9}";
        String stripped = ResultSummaryJson.stripTopLevelKey(json, ResultSummaryJson.ENGINE_RESULT_KEY);
        assertFalse(stripped.contains("engineResult"));
        assertTrue(stripped.contains("\"ruleGroupCount\":2"));
        assertTrue(stripped.contains("\"totalVulnerabilities\":9"));
    }

    @Test
    void sanitizeForStorageDropsEngineResult() {
        String json = "{\"engineResult\":{\"1\":[{\"payload\":\"abc\"}]},\"ruleGroupCount\":1,\"totalVulnerabilities\":1}";
        String stored = ResultSummaryJson.sanitizeForStorage(json);
        assertFalse(stored.contains("engineResult"));
        assertFalse(stored.contains("payload"));
        assertTrue(stored.contains("ruleGroupCount"));
    }

    @Test
    void toBoundedMapDoesNotMaterializeEngineResult() {
        StringJoiner findings = new StringJoiner(",", "[", "]");
        for (int i = 0; i < 2000; i++) {
            findings.add("{\"id\":" + i + ",\"message\":\"payload-" + i + "\"}");
        }
        String json = "{\"ruleGroupCount\":1,\"totalVulnerabilities\":2000,\"engineResult\":{\"7\":"
                + findings + "}}";
        Map<String, Object> map = ResultSummaryJson.toBoundedMap(mapper, json);
        assertNotNull(map);
        assertFalse(map.containsKey("engineResult"));
        assertEquals(1, ((Number) map.get("ruleGroupCount")).intValue());
        assertEquals(2000, ((Number) map.get("totalVulnerabilities")).intValue());
    }

    @Test
    void toCardJsonKeepsListScalars() {
        String json = "{\"ruleGroupCount\":3,\"totalVulnerabilities\":12,\"completeness\":\"PARTIAL\","
                + "\"engineResult\":{\"1\":[]},\"componentScan\":{\"totalComponents\":4,\"intelSnapshot\":{\"huge\":1}},"
                + "\"analysis\":{\"requestedEngine\":\"A\",\"effectiveEngine\":\"B\",\"degradedReason\":\"d\","
                + "\"metrics\":{\"candidateFindingCount\":9,\"persistedFindingCount\":8}}}";
        String card = ResultSummaryJson.toCardJson(json);
        assertNotNull(card);
        assertFalse(card.contains("engineResult"));
        assertFalse(card.contains("intelSnapshot"));
        assertTrue(card.contains("\"totalVulnerabilities\":12"));
        assertTrue(card.contains("candidateFindingCount"));
    }

    @Test
    void toCardJsonKeepsPersistedVulnerabilityCount() {
        String json = "{\"ruleGroupCount\":1,\"totalVulnerabilities\":65,\"persistedVulnerabilities\":22}";
        String card = ResultSummaryJson.toCardJson(json);
        assertNotNull(card);
        assertTrue(card.contains("\"totalVulnerabilities\":65"));
        assertTrue(card.contains("\"persistedVulnerabilities\":22"));
    }

    @Test
    void toCardJsonReturnsNullForBlank() {
        assertNull(ResultSummaryJson.toCardJson(null));
        assertNull(ResultSummaryJson.toCardJson(""));
    }
}
