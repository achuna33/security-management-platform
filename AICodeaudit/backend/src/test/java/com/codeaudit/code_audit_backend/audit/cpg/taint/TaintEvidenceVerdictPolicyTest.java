package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintEvidenceVerdictPolicyTest {

    @Test
    void assumedSourceCannotProduceProven() {
        assertEquals(FindingVerdict.CANDIDATE,
                TaintEvidenceVerdictPolicy.resolveFinal(true, true, false));
        assertEquals(FindingVerdict.INCONCLUSIVE,
                TaintEvidenceVerdictPolicy.resolveFinal(false, true, false));
        assertTrue(TaintEvidenceVerdictPolicy.degradationReason(true, true, false)
                .contains("ASSUMED_SOURCE_ALL_PARAMS"));
    }

    @Test
    void missingArgumentBindingCannotProduceSafeConclusion() {
        assertEquals(FindingVerdict.INCONCLUSIVE,
                TaintEvidenceVerdictPolicy.resolveFinal(false, false, true));
        assertTrue(TaintEvidenceVerdictPolicy.degradationReason(false, false, true)
                .contains("CROSS_HOP_ARGUMENT_BINDING_INCOMPLETE"));
    }

    @Test
    void completeEvidenceKeepsAuthoritativeVerdicts() {
        assertEquals(FindingVerdict.PROVEN,
                TaintEvidenceVerdictPolicy.resolveFinal(true, false, false));
        assertEquals(FindingVerdict.NOT_REACHABLE,
                TaintEvidenceVerdictPolicy.resolveFinal(false, false, false));
    }
}
