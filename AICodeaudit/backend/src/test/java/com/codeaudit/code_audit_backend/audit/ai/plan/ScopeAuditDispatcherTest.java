package com.codeaudit.code_audit_backend.audit.ai.plan;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

class ScopeAuditDispatcherTest {
    private final ScopeAuditDispatcher dispatcher = new ScopeAuditDispatcher(null,
            mock(FindingEvidencePersistenceService.class), mock(VulnerabilityRepository.class));

    @Test
    void unavailableOrUnresolvedScopeNeverBecomesClean() {
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity();
        unit.setUnitKey("src/Orders.java#load");
        assertFalse(dispatcher.dispatch(unit, 1L, null).clean);
        assertNotNull(dispatcher.dispatch(unit, 1L, null).error);
        for (String answer : new String[]{"not json", "{}", "{\"verdict\":\"需要人工复核\"}",
                "{\"verdict\":\"不是漏洞\"}", "{\"verdict\":\"不存在漏洞\"}"}) {
            ScopeAuditDispatcher.ScopeResult result = dispatcher.conclude(unit, 1L, answer, 20, 1);
            assertFalse(result.clean);
            assertNotNull(result.error);
        }
    }

    @Test
    void publicationFailureIsNotCleanNorSuccessful() {
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity();
        unit.setUnitKey("src/Orders.java#load");
        ScopeAuditDispatcher.ScopeResult result = dispatcher.conclude(unit, 1L,
                "{\"verdict\":\"存在漏洞\",\"risk_evidence\":\""
                        + "Concrete source path and independently established constraint with enough evidence for persistence."
                        + "\"}", 20, 1);
        assertFalse(result.clean);
        assertEquals("PUBLICATION_FAILED", result.error);
    }
}
