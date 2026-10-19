package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 全引擎统一 verdict→漏洞行落库闸门口径：
 * 负判定（SANITIZED/NOT_REACHABLE/INCONCLUSIVE）只落证据；
 * SQL 注入非 PROVEN 只落证据；其余落漏洞行。
 * 该口径是后续 memo 键修复与采样回写标记的可验证地基，任何变化都必须在此显式更新。
 */
class FindingVerdictGateTest {

    @Test
    void negativeVerdictsAreEvidenceOnlyForAllRules() {
        for (FindingVerdict verdict : new FindingVerdict[]{
                FindingVerdict.SANITIZED, FindingVerdict.NOT_REACHABLE, FindingVerdict.INCONCLUSIVE}) {
            assertTrue(FindingVerdictGate.isEvidenceOnly(verdict), verdict + " 应为只落证据");
            assertFalse(FindingVerdictGate.shouldPersistVulnerability(verdict, false),
                    verdict + " 非 SQLi 规则不得落漏洞行（历史口径分裂回归点）");
            assertFalse(FindingVerdictGate.shouldPersistVulnerability(verdict, true),
                    verdict + " SQLi 规则不得落漏洞行");
        }
    }

    @Test
    void provenAlwaysPersists() {
        assertTrue(FindingVerdictGate.shouldPersistVulnerability(FindingVerdict.PROVEN, false));
        assertTrue(FindingVerdictGate.shouldPersistVulnerability(FindingVerdict.PROVEN, true));
    }

    @Test
    void candidatePersistsExceptSqlInjection() {
        // CANDIDATE 是"疑似"结论：非 SQLi 规则落漏洞行（open）待复核，SQLi 精度闸门拦截
        assertTrue(FindingVerdictGate.shouldPersistVulnerability(FindingVerdict.CANDIDATE, false));
        assertFalse(FindingVerdictGate.shouldPersistVulnerability(FindingVerdict.CANDIDATE, true));
    }

    @Test
    void provenAndCandidateAreNotEvidenceOnly() {
        assertFalse(FindingVerdictGate.isEvidenceOnly(FindingVerdict.PROVEN));
        assertFalse(FindingVerdictGate.isEvidenceOnly(FindingVerdict.CANDIDATE));
    }
}
