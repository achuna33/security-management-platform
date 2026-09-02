package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 与现网 Orchestrator#resolveSupplementChunks 关键文案/配额对拍（建设期门禁）。
 */
class SupplementMethodParityTest {

    @Test
    void emptyMethodsGuidance_matchesAuditPromptDefaults() {
        assertEquals(AuditPromptDefaults.EMPTY_REQUESTED_METHODS_GUIDANCE,
                SupplementMethodService.EMPTY_METHODS_GUIDANCE);
    }

    @Test
    void maxPerRound_matchesLegacyCap() {
        assertEquals(8, SupplementMethodService.MAX_METHODS_PER_ROUND);
    }

    @Test
    void statusEnum_coversPlanFailureCodes() {
        assertTrue(SupplementMethodStatus.valueOf("FOUND") != null);
        assertTrue(SupplementMethodStatus.valueOf("MISSING") != null);
        assertTrue(SupplementMethodStatus.valueOf("AMBIGUOUS") != null);
        assertTrue(SupplementMethodStatus.valueOf("OUT_OF_CLOSURE") != null);
        assertTrue(SupplementMethodStatus.valueOf("ALREADY_SENT") != null);
        assertTrue(SupplementMethodStatus.valueOf("INVALID") != null);
        assertEquals(6, SupplementMethodStatus.values().length);
    }
}
