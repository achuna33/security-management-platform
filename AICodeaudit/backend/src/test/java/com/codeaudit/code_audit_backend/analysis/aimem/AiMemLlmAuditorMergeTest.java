package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class AiMemLlmAuditorMergeTest {

    @Test
    void fallbackMergeKeepsIndependentSinksAtSameLocation() {
        UnifiedFinding sql = finding("SQL_INJECTION", "SQLI_USER", "query");
        UnifiedFinding command = finding("COMMAND_INJECTION", "CMD_USER", "exec");

        List<UnifiedFinding> merged = AiMemLlmAuditor.mergeFindings(
                Collections.singletonList(sql), Collections.singletonList(command));

        assertEquals(2, merged.size());
    }

    @Test
    void fallbackMergeStillDeduplicatesTheSameFinding() {
        UnifiedFinding first = finding("SQL_INJECTION", "SQLI_USER", "query");
        UnifiedFinding repeated = finding("SQL_INJECTION", "SQLI_USER", "query");
        repeated.setDescription("The same finding was reworded by the fallback model.");
        repeated.getEvidence().get(0).setLine(140);

        List<UnifiedFinding> merged = AiMemLlmAuditor.mergeFindings(
                Collections.singletonList(first), Collections.singletonList(repeated));

        assertEquals(1, merged.size());
    }

    private static UnifiedFinding finding(String type, String rule, String sink) {
        EvidenceStep step = EvidenceStep.builder()
                .sequence(1)
                .kind("sink")
                .role("sink")
                .file("src/App.java")
                .line(40)
                .methodName(sink)
                .methodSignature("src.App." + sink + "(String)")
                .logicalId("src.App." + sink + "(String)")
                .variable("input")
                .description("input reaches " + sink)
                .build();
        return UnifiedFinding.builder()
                .title(type)
                .type(type)
                .ruleCode(rule)
                .rulePattern(sink)
                .file("src/App.java")
                .line(40)
                .methodName("handle")
                .description("untrusted input reaches sink")
                .evidence(Collections.singletonList(step))
                .build();
    }
}
