package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JavaDeepFindingPersistenceSourceKindTest {

    @Mock
    private SastRuleService sastRuleService;
    @Mock
    private FindingEvidencePersistenceService findingEvidencePersistenceService;

    @Test
    void copiesEvidenceSourceKindAsExtraWithoutBasePercent() {
        Map<String, Object> source = new LinkedHashMap<String, Object>();
        source.put("kind", "dataflow_source");
        source.put("sourceKind", "WEB_REQUEST_PARAMETER");
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("findingKey", "finding-1001");
        row.put("ruleCode", "sast:1001");
        row.put("file", "Demo.java");
        row.put("line", 4);
        row.put("proofStatus", "CANDIDATE");
        row.put("confidenceScore", 0.45d);
        row.put("dataFlowEvidence", Collections.singletonList(source));

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-deep")
                .projectId(1L)
                .taskId(2L)
                .build();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-deep")
                .effectiveEngine(AnalysisEngineCodes.JAVA_DEEP)
                .legacyRuleResults(Collections.singletonMap(
                        1001L, Collections.singletonList(row)))
                .build();
        when(sastRuleService.getRuleById(1001L)).thenReturn(null);

        new JavaDeepFindingPersistenceService(sastRuleService, findingEvidencePersistenceService)
                .persist(request, result);

        ArgumentCaptor<UnifiedFinding> captor = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingEvidencePersistenceService).persist(
                eq("run-deep"), captor.capture(), any(String.class), eq(true));
        assertEquals("WEB_REQUEST_PARAMETER", captor.getValue().getScoreBreakdown().get("sourceKind"));
        assertFalse(captor.getValue().getScoreBreakdown().containsKey("basePercent"));
        assertEquals(0.45d, captor.getValue().getConfidenceScore(), 0.0001d);
    }
}
