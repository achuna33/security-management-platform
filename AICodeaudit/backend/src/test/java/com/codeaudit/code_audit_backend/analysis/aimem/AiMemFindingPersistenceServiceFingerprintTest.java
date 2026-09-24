package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AiMemFindingPersistenceServiceFingerprintTest {

    @Test
    void persistenceAssignsIndependentStableKeysWithoutCollapsingSinks() {
        FindingEvidencePersistenceService persistence = mock(FindingEvidencePersistenceService.class);
        when(persistence.persist(anyString(), any(UnifiedFinding.class), any(), anyBoolean()))
                .thenReturn(1L);
        AiMemFindingPersistenceService service = new AiMemFindingPersistenceService(persistence);

        UnifiedFinding sql = finding("SQL_INJECTION", "SQLI_USER", "query");
        UnifiedFinding command = finding("COMMAND_INJECTION", "CMD_USER", "exec");
        UnifiedFinding repeated = finding("SQL_INJECTION", "SQLI_USER", "query");
        AnalysisRequest request = AnalysisRequest.builder().analysisRunId("run-1")
                .projectId(7L).taskId(8L).build();
        AnalysisResult result = AnalysisResult.builder().analyzerVersion("test").findings(
                Arrays.asList(sql, command, repeated)).build();

        assertEquals(3, service.persist(request, result));
        assertNotEquals(sql.getFindingKey(), command.getFindingKey());
        assertEquals(sql.getFindingKey(), repeated.getFindingKey());
    }

    private static UnifiedFinding finding(String type, String rule, String sink) {
        EvidenceStep step = EvidenceStep.builder()
                .sequence(1).kind("sink").role("sink").file("src/App.java").line(40)
                .methodName(sink).methodSignature("src.App." + sink + "(String)")
                .logicalId("src.App." + sink + "(String)").variable("input")
                .description("input reaches " + sink).build();
        return UnifiedFinding.builder().title(type).type(type).ruleCode(rule)
                .rulePattern(sink).file("src/App.java").line(40).methodName("handle")
                .description("untrusted input reaches sink")
                .evidence(Collections.singletonList(step)).build();
    }
}
