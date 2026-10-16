package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SastRuleNeo4jEngineResumeTest {

    @Test
    void executeRuleQueryResumesFromStoredCursorThenClearsOnComplete() {
        TaintResumeStore store = new TaintResumeStore();
        SastCallChainQueryService query = mock(SastCallChainQueryService.class);
        SastRuleSchemaValidator validator = mock(SastRuleSchemaValidator.class);
        when(validator.resolveMethodSinkPattern(any(SastRule.class))).thenReturn("exec\\(");

        SastCallChainQueryResult truncated = new SastCallChainQueryResult(
                Collections.<java.util.Map<String, Object>>emptyList(),
                true, 80L, 120, 50, 50, 12, 50, 50);
        SastCallChainQueryResult complete = new SastCallChainQueryResult(
                Collections.<java.util.Map<String, Object>>emptyList(),
                false, 80L, 30, 30, 50, 12, 50, 80);
        when(query.queryCallChainsDetailed(eq(9), eq("exec\\("), any(), any(TaintQueryResumeCursor.class)))
                .thenReturn(truncated)
                .thenReturn(complete);

        SastRuleNeo4jEngine engine = new SastRuleNeo4jEngine(
                mock(SastRuleService.class),
                mock(ProjectService.class),
                mock(VulnerabilityService.class),
                mock(TaintTrackingCoordinator.class),
                mock(CPGParserEngine.class),
                mock(ComponentVulnerabilityRepository.class),
                mock(ProjectComponentRepository.class),
                query,
                mock(SastScanProperties.class),
                mock(IncrementalSastFilter.class),
                mock(ScanStageExecutorService.class),
                validator,
                mock(FindingEvidencePersistenceService.class),
                store,
                mock(com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService.class));

        SastRule rule = new SastRule();
        SastCallChainQueryResult first = engine.executeRuleQuery(rule, 9);
        assertTrue(first.isTruncated());
        assertEquals(30, first.getUnanalyzedSinkCount());
        assertEquals(50, store.peekSkip(9, "exec\\("));

        ArgumentCaptor<TaintQueryResumeCursor> cursor = ArgumentCaptor.forClass(TaintQueryResumeCursor.class);
        engine.executeRuleQuery(rule, 9);
        verify(query, org.mockito.Mockito.times(2))
                .queryCallChainsDetailed(eq(9), eq("exec\\("), any(), cursor.capture());
        assertEquals(50, cursor.getAllValues().get(1).getSinkSkip());
        assertEquals(0, store.peekSkip(9, "exec\\("));
        assertNull(complete.getResumeCursor());
    }
}
