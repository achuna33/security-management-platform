package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class NodeGraphCandidateServiceTest {

    @Test
    void sinkNamesIncludeExecAndEval() {
        NodeGraphCandidateService service = new NodeGraphCandidateService(
                mock(Neo4jService.class), mock(SastRuleService.class));
        Set<String> names = service.sinkMethodNames(Collections.<String>emptySet());
        assertTrue(names.contains("exec"));
        assertTrue(names.contains("eval"));
        assertTrue(names.contains("redirect"));
    }

    @Test
    void emptyProjectReturnsNoCandidates() {
        NodeGraphCandidateService service = new NodeGraphCandidateService(
                mock(Neo4jService.class), mock(SastRuleService.class));
        assertTrue(service.collectCandidateSinkMethods(null).isEmpty());
    }

    @Test
    void neo4jHitsReturnJsLogicalIdsAndAllowDepth12() {
        Neo4jService neo4jService = mock(Neo4jService.class);
        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getRulesByLanguage("javascript")).thenReturn(Collections.emptyList());
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("logicalId", "js:app.js#exec");
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        rows.add(row);
        when(neo4jService.executeQuery(anyString(), anyMap())).thenReturn(rows);
        NodeGraphCandidateService service = new NodeGraphCandidateService(neo4jService, sastRuleService);
        List<String> candidates = service.collectCandidateSinkMethods(42L);
        assertEquals(1, candidates.size());
        assertEquals("js:app.js#exec", candidates.get(0));
        assertEquals(12, NodeGraphCandidateService.DEEP_CALL_DEPTH);
    }

    @Test
    void neo4jFailureReturnsEmptyForFullScanFallback() {
        Neo4jService neo4jService = mock(Neo4jService.class);
        when(neo4jService.executeQuery(anyString(), anyMap())).thenThrow(new RuntimeException("down"));
        NodeGraphCandidateService service = new NodeGraphCandidateService(
                neo4jService, mock(SastRuleService.class));
        assertTrue(service.collectCandidateSinkMethods(1L).isEmpty());
    }
}
