package com.codeaudit.code_audit_backend.analysis.csharp;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class CsharpFindingPersistenceServiceTest {

    @Test
    void provenXssPersistsVulnerabilityRow() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("csharp-xss");
        finding.setType("XSS");
        finding.setProofStatus(FindingVerdict.PROVEN);
        assertTrue(CsharpFindingPersistenceService.persistVulnerabilityRow(finding));
        assertEquals(FindingVerdict.PROVEN, finding.getProofStatus());
    }

    @Test
    void sqlInjectionPersistsVulnerabilityRowWhenProven() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("csharp-sql-injection");
        finding.setType("SQL_INJECTION");
        finding.setProofStatus(FindingVerdict.PROVEN);
        assertTrue(CsharpFindingPersistenceService.persistVulnerabilityRow(finding));
        assertEquals(FindingVerdict.PROVEN, finding.getProofStatus());
    }

    @Test
    void sqlInjectionCandidateDoesNotPersistVulnerabilityRow() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("csharp-sql-injection");
        finding.setType("SQL_INJECTION");
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        assertFalse(CsharpFindingPersistenceService.persistVulnerabilityRow(finding));
    }

    @Test
    void sanitizedIsEvidenceOnly() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("csharp-xss");
        finding.setType("XSS");
        finding.setProofStatus(FindingVerdict.SANITIZED);
        assertFalse(CsharpFindingPersistenceService.persistVulnerabilityRow(finding));
    }

    @Test
    void candidateXssMayPersistVulnerabilityRow() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("csharp-xss");
        finding.setType("XSS");
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        assertTrue(CsharpFindingPersistenceService.persistVulnerabilityRow(finding));
    }

    @Test
    void persistWritesSqlVulnerabilityWhenProven() {
        FindingEvidencePersistenceService evidence = mock(FindingEvidencePersistenceService.class);
        CsharpFindingPersistenceService service = new CsharpFindingPersistenceService(evidence, new com.fasterxml.jackson.databind.ObjectMapper());
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("csharp-sql-injection");
        finding.setType("SQL_INJECTION");
        finding.setProofStatus(FindingVerdict.PROVEN);
        AnalysisRequest request = AnalysisRequest.builder().analysisRunId("run-cs").projectId(1L).taskId(2L).build();
        AnalysisResult result = AnalysisResult.builder().findings(Collections.singletonList(finding)).build();

        service.persist(request, result);

        ArgumentCaptor<Boolean> writeRow = ArgumentCaptor.forClass(Boolean.class);
        verify(evidence).persist(eq("run-cs"), any(UnifiedFinding.class), isNull(), writeRow.capture());
        assertEquals(FindingVerdict.PROVEN, finding.getProofStatus());
        assertTrue(writeRow.getValue().booleanValue());
    }

    @Test
    void persistSkipsFindingsNotInRequestRuleCodes() {
        FindingEvidencePersistenceService evidence = mock(FindingEvidencePersistenceService.class);
        CsharpFindingPersistenceService service = new CsharpFindingPersistenceService(evidence, new com.fasterxml.jackson.databind.ObjectMapper());
        UnifiedFinding xss = new UnifiedFinding();
        xss.setRuleCode("csharp-xss");
        xss.setType("XSS");
        xss.setProofStatus(FindingVerdict.CANDIDATE);
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-rules")
                .ruleCodes(Collections.singletonList("csharp-sql-injection"))
                .build();
        AnalysisResult result = AnalysisResult.builder().findings(Collections.singletonList(xss)).build();
        assertEquals(0, service.persist(request, result));
        org.mockito.Mockito.verify(evidence, org.mockito.Mockito.never())
                .persist(anyString(), any(UnifiedFinding.class), isNull(), anyBoolean());
    }

    @Test
    void persistMapsWorkerFactsProvenThroughMapperThenGatesSql() {
        FindingEvidencePersistenceService evidence = mock(FindingEvidencePersistenceService.class);
        CsharpFindingPersistenceService service = new CsharpFindingPersistenceService(evidence, new com.fasterxml.jackson.databind.ObjectMapper());
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("ruleCode", "csharp-sql-injection");
        row.put("type", "SQL_INJECTION");
        row.put("verdict", "PROVEN");
        row.put("file", "Home.cs");
        row.put("line", Integer.valueOf(12));
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("schemaVersion", "csharp-facts-v1");
        facts.put("findings", Collections.singletonList(row));
        AnalysisResult result = CsharpFactMapper.toResult("run-map", facts);
        AnalysisRequest request = AnalysisRequest.builder().analysisRunId("run-map").build();

        service.persist(request, result);

        ArgumentCaptor<Boolean> writeRow = ArgumentCaptor.forClass(Boolean.class);
        verify(evidence).persist(eq("run-map"), any(UnifiedFinding.class), isNull(), writeRow.capture());
        assertEquals(FindingVerdict.PROVEN, result.getFindings().get(0).getProofStatus());
        assertTrue(writeRow.getValue().booleanValue());
        assertTrue(result.getCallGraph() == null || result.getCallGraph().isEmpty());
    }
}
