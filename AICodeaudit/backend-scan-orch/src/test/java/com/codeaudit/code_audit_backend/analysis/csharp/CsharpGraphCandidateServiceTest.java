package com.codeaudit.code_audit_backend.analysis.csharp;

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
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CsharpGraphCandidateServiceTest {

    @Test
    void sinkNamesIncludeFromSqlRawAndProcessStartTokens() {
        CsharpGraphCandidateService service = new CsharpGraphCandidateService(
                mock(Neo4jService.class), mock(SastRuleService.class));
        Set<String> names = service.sinkMethodNames(Collections.<String>emptySet());
        assertTrue(names.contains("fromsqlraw"));
        assertTrue(names.contains("executesqlraw"));
        assertTrue(names.contains("start"));
        assertTrue(names.contains("write"));
    }

    @Test
    void enabledRuleCodesForScanEmptyWhenNoRulesLoaded() {
        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getRulesByLanguage("csharp")).thenReturn(Collections.emptyList());
        CsharpGraphCandidateService service = new CsharpGraphCandidateService(
                mock(Neo4jService.class), sastRuleService);
        assertTrue(service.enabledRuleCodesForScan().isEmpty());
    }

    @Test
    void emptyProjectReturnsNoCandidates() {
        CsharpGraphCandidateService service = new CsharpGraphCandidateService(
                mock(Neo4jService.class), mock(SastRuleService.class));
        assertTrue(service.collectCandidateSinkMethods(null).isEmpty());
    }

    @Test
    void neo4jHitsReturnCsharpLogicalIdsWithoutRaisingCallDepth() {
        Neo4jService neo4jService = mock(Neo4jService.class);
        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getRulesByLanguage("csharp")).thenReturn(Collections.emptyList());
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("logicalId", "csharp:Home.cs#Db.ExecuteSqlRaw");
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        rows.add(row);
        when(neo4jService.executeQuery(anyString(), anyMap())).thenReturn(rows);
        CsharpGraphCandidateService service = new CsharpGraphCandidateService(neo4jService, sastRuleService);
        List<String> candidates = service.collectCandidateSinkMethods(42L);
        assertEquals(1, candidates.size());
        assertEquals("csharp:Home.cs#Db.ExecuteSqlRaw", candidates.get(0));
    }

    @Test
    void neo4jFailureReturnsEmptyForFullScanFallback() {
        Neo4jService neo4jService = mock(Neo4jService.class);
        when(neo4jService.executeQuery(anyString(), anyMap())).thenThrow(new RuntimeException("down"));
        CsharpGraphCandidateService service = new CsharpGraphCandidateService(
                neo4jService, mock(SastRuleService.class));
        assertTrue(service.collectCandidateSinkMethods(1L).isEmpty());
    }
}
