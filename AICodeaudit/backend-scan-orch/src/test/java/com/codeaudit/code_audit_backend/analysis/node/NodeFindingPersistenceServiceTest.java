package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeFindingPersistenceServiceTest {

    @Test
    void nosqlCandidateIsNotBlockedBySqlProvenGate() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("js-nosql-injection");
        finding.setType("NOSQL_INJECTION");
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        assertFalse(NodeFindingPersistenceService.isSqlInjectionFinding(finding));
        assertTrue(NodeFindingPersistenceService.isNosqlInjectionFinding(finding));
        assertTrue(NodeFindingPersistenceService.persistVulnerabilityRow(finding));
    }

    @Test
    void sqlCandidateDoesNotPersistVulnerabilityRow() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("js-sql-injection");
        finding.setType("SQL_INJECTION");
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        assertTrue(NodeFindingPersistenceService.isSqlInjectionFinding(finding));
        assertFalse(NodeFindingPersistenceService.persistVulnerabilityRow(finding));
    }

    @Test
    void sqlProvenPersists() {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setRuleCode("js-sql-injection");
        finding.setType("SQL_INJECTION");
        finding.setProofStatus(FindingVerdict.PROVEN);
        assertTrue(NodeFindingPersistenceService.persistVulnerabilityRow(finding));
    }
}
