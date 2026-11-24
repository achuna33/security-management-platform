package com.codeaudit.code_audit_backend.audit.ai.plan;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ScopeAuditDispatcherTest {
    private final ScopeAuditDispatcher dispatcher = new ScopeAuditDispatcher(null,
            mock(FindingEvidencePersistenceService.class), mock(VulnerabilityRepository.class));

    private static final String CONFIRMED_ANSWER = "{\"verdict\":\"存在漏洞\",\"risk_evidence\":\""
            + "Concrete source path and independently established constraint with enough evidence for persistence."
            + "\"}";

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
                CONFIRMED_ANSWER, 20, 1);
        assertFalse(result.clean);
        assertEquals("PUBLICATION_FAILED", result.error);
    }

    /**
     * TODO-226 / W0-2：范围审计确认行的结论列只写白名单规范值——读侧归一与精确匹配的
     * 消费方（命中缺陷轨道、完成事件 isVulnerable）口径一致，来源由 rule_code=plan-scope-audit 承担。
     */
    @Test
    void confirmedScopeFindingWritesWhitelistedConclusion() {
        FindingEvidencePersistenceService persistence = mock(FindingEvidencePersistenceService.class);
        VulnerabilityRepository vulnerabilities = mock(VulnerabilityRepository.class);
        Vulnerability row = new Vulnerability();
        row.setId(77L);
        when(persistence.persist(eq("plan-scope"), any(UnifiedFinding.class), isNull(), eq(true))).thenReturn(77L);
        when(vulnerabilities.findById(77L)).thenReturn(Optional.of(row));
        when(vulnerabilities.save(row)).thenAnswer(invocation -> invocation.getArgument(0));
        ScopeAuditDispatcher scoped = new ScopeAuditDispatcher(null, persistence, vulnerabilities);
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity();
        unit.setUnitKey("src/Orders.java#load");

        ScopeAuditDispatcher.ScopeResult result = scoped.conclude(unit, 1L, CONFIRMED_ANSWER, 20, 1);

        assertEquals(Long.valueOf(77L), result.vulnerabilityId, "确认发现必须已落库: " + result.error);
        assertNull(result.error);
        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE, row.getAiAuditConclusion());
    }
}
