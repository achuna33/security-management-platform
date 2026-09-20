package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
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
    void incompleteBindingCannotProduceProven() {
        assertEquals(FindingVerdict.CANDIDATE,
                TaintEvidenceVerdictPolicy.resolveFinal(true, false, true));
        assertEquals(FindingVerdict.INCONCLUSIVE,
                TaintEvidenceVerdictPolicy.resolveFinal(false, false, true));
    }

    @Test
    void sanitizerThatDoesNotDominateIsNotSanitizedWhenSinkStillHit() {
        assertEquals(FindingVerdict.PROVEN,
                TaintEvidenceVerdictPolicy.resolveFinal(true, false, false, true));
        assertNotEquals(FindingVerdict.SANITIZED,
                TaintEvidenceVerdictPolicy.resolveFinal(true, false, false, true));
    }

    @Test
    void sanitizerDominatingWithoutHitIsSanitized() {
        assertEquals(FindingVerdict.SANITIZED,
                TaintEvidenceVerdictPolicy.resolveFinal(false, false, false, true));
    }

    @Test
    void mixedCallContextUsesIncompleteBindingNotProven() {
        assertTrue(CallContextKey.multipleCallSites(
                java.util.Arrays.asList(
                        relation("tainted", "[method]Helper.echo(", 0, 10),
                        relation("safe", "[method]Helper.echo(", 0, 12)),
                "echo"));
        assertEquals(FindingVerdict.CANDIDATE,
                TaintEvidenceVerdictPolicy.resolveFinal(true, false, true));
    }

    private static com.codeaudit.code_audit_backend.audit.parser.CodeParser.DataFlowRelation relation(
            String source, String target, int argIndex, int line) {
        com.codeaudit.code_audit_backend.audit.parser.CodeParser.DataFlowRelation relation =
                new com.codeaudit.code_audit_backend.audit.parser.CodeParser.DataFlowRelation();
        relation.setSourceVariable(source);
        relation.setTargetVariable(target);
        relation.setArgIndex(argIndex);
        relation.setLine(line);
        return relation;
    }
}
