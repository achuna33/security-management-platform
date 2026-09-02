package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JavaDeepFindingPersistenceServiceTest {

    @Mock
    private SastRuleService sastRuleService;
    @Mock
    private FindingEvidencePersistenceService findingEvidencePersistenceService;

    @Test
    void persistsWorkerFindingThroughCanonicalEvidenceService() {
        SastRule rule = new SastRule();
        rule.setId(1001L);
        rule.setRuleName("Command injection");
        rule.setRuleDescription("Untrusted command reaches Runtime.exec");
        rule.setRuleType("command_injection");
        rule.setSeverity("HIGH");
        rule.setMethodSinkPattern("Runtime.exec");
        when(sastRuleService.getRuleById(1001L)).thenReturn(rule);

        Map<String, Object> sourceAttributes = new LinkedHashMap<String, Object>();
        sourceAttributes.put("kind", "dataflow_source");
        sourceAttributes.put("file", "Demo.java");
        sourceAttributes.put("line", 3);
        sourceAttributes.put("variable", "cmd");
        sourceAttributes.put("sourceKind", "HTTP_REQUEST_PARAMETER");
        sourceAttributes.put("provenance", "SERVLET_API_CALL");
        sourceAttributes.put("trustBoundary", "HTTP_REQUEST");
        Map<String, Object> sinkAttributes = new LinkedHashMap<String, Object>();
        sinkAttributes.put("kind", "dataflow_sink");
        sinkAttributes.put("file", "Demo.java");
        sinkAttributes.put("line", 4);
        sinkAttributes.put("criticalSlots", Collections.singletonList("argument:0"));
        sinkAttributes.put("securityContext", "COMMAND_EXECUTION");
        Map<String, Object> heapAttributes = new LinkedHashMap<String, Object>();
        heapAttributes.put("kind", "dataflow_heap");
        heapAttributes.put("file", "Demo.java");
        heapAttributes.put("line", 3);
        heapAttributes.put("variables", Collections.singletonList("values"));
        heapAttributes.put("effect", "HAVOC");
        heapAttributes.put("reason", "HEAP_ESCAPE_UNKNOWN");
        Map<String, Object> arrayAttributes = new LinkedHashMap<String, Object>();
        arrayAttributes.put("kind", "dataflow_container");
        arrayAttributes.put("file", "Demo.java");
        arrayAttributes.put("line", 4);
        arrayAttributes.put("container", "values");
        arrayAttributes.put("operation", "array_read");
        arrayAttributes.put("index", "1");
        arrayAttributes.put("description", "array array_read values[1]");

        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("findingKey", "finding-1001");
        row.put("ruleCode", "sast:1001");
        row.put("file", "Demo.java");
        row.put("line", 4);
        row.put("methodName", "run");
        row.put("proofStatus", "PROVEN");
        row.put("confidenceScore", 0.92d);
        row.put("dataFlowEvidence", Arrays.asList(
                sourceAttributes, arrayAttributes, heapAttributes, sinkAttributes));

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-java-deep-1")
                .projectId(7L)
                .taskId(42L)
                .build();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-java-deep-1")
                .effectiveEngine(AnalysisEngineCodes.JAVA_DEEP)
                .analyzerVersion("java-analysis-worker-0.15.0")
                .modelPackVersion("rules-v3")
                .legacyRuleResults(Collections.singletonMap(
                        1001L, Collections.singletonList(row)))
                .build();

        JavaDeepFindingPersistenceService service = new JavaDeepFindingPersistenceService(
                sastRuleService, findingEvidencePersistenceService);
        int saved = service.persist(request, result);

        assertEquals(1, saved);
        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingEvidencePersistenceService).persist(
                eq("run-java-deep-1"), finding.capture(), any(String.class), eq(true));
        assertEquals(FindingVerdict.PROVEN, finding.getValue().getProofStatus());
        assertEquals("java-analysis-worker-0.15.0", finding.getValue().getEngineVersion());
        assertEquals("java-deep-semantic/13", finding.getValue().getAlgorithmVersion());
        assertEquals("rules-v3", finding.getValue().getRuleVersion());
        assertEquals(4, finding.getValue().getEvidence().size());
        assertEquals("SOURCE", finding.getValue().getEvidence().get(0).getRole());
        assertEquals("HTTP_REQUEST_PARAMETER",
                finding.getValue().getEvidence().get(0).getAttributes().get("sourceKind"));
        assertEquals("dataflow_container", finding.getValue().getEvidence().get(1).getKind());
        assertEquals("array_read", finding.getValue().getEvidence().get(1).getAttributes().get("operation"));
        assertEquals("1", finding.getValue().getEvidence().get(1).getAttributes().get("index"));
        assertEquals("dataflow_heap", finding.getValue().getEvidence().get(2).getKind());
        assertEquals("HAVOC", finding.getValue().getEvidence().get(2).getAttributes().get("effect"));
        assertEquals("HEAP_ESCAPE_UNKNOWN",
                finding.getValue().getEvidence().get(2).getAttributes().get("reason"));
        assertEquals("SINK", finding.getValue().getEvidence().get(3).getRole());
        assertTrue(finding.getValue().getEvidence().get(3).getAttributes()
                .containsKey("criticalSlots"));
    }
}
