package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.AnalysisMetrics;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.dto.JavaDeepRulePreviewRequest;
import com.codeaudit.code_audit_backend.dto.JavaDeepRulePreviewResponse;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class JavaDeepRulePreviewServiceTest {

    @Test
    @SuppressWarnings("unchecked")
    void buildsInlineWorkerPreviewRequestAndSummarizesResult() {
        JavaDeepRulePackService rulePackService = mock(JavaDeepRulePackService.class);
        JavaDeepWorkerClient workerClient = mock(JavaDeepWorkerClient.class);
        JavaDeepRulePreviewService service = new JavaDeepRulePreviewService(
                rulePackService,
                new JavaDeepRuleFieldValidator(),
                workerClient);

        JavaDeepRulePack rulePack = JavaDeepRulePack.builder()
                .schemaVersion(JavaDeepRulePackService.SCHEMA_VERSION)
                .source("preview")
                .version("preview-rules")
                .rules(Collections.singletonList(JavaDeepRuleSpec.builder()
                        .ruleCode("sast:0")
                        .name("命令执行")
                        .sinkPatterns(Collections.singletonList("Runtime\\.getRuntime\\(\\)\\.exec"))
                        .build()))
                .build();
        when(workerClient.remoteAvailable()).thenReturn(true);
        when(rulePackService.buildPreviewRulePack(any())).thenReturn(rulePack);

        Map<String, Object> stageMetrics = new HashMap<String, Object>();
        stageMetrics.put("provenFindingCount", 1);
        stageMetrics.put("candidateOnlyFindingCount", 0);
        Map<String, Object> finding = new HashMap<String, Object>();
        finding.put("file", "Preview.java");
        finding.put("line", 4);
        finding.put("proofStatus", "PROVEN");
        Map<Long, List<Map<String, Object>>> legacy = new HashMap<Long, List<Map<String, Object>>>();
        legacy.put(0L, Collections.singletonList(finding));
        when(workerClient.preview(any(AnalysisRequest.class))).thenReturn(AnalysisResult.builder()
                .metrics(AnalysisMetrics.builder()
                        .candidateFindingCount(1)
                        .ruleGroupCount(1)
                        .stageMetrics(stageMetrics)
                        .build())
                .legacyRuleResults(legacy)
                .build());

        JavaDeepRulePreviewRequest request = new JavaDeepRulePreviewRequest();
        request.setRuleName("命令执行");
        request.setSeverity("HIGH");
        request.setRuleType("command_injection");
        request.setPattern(" Runtime\\.getRuntime\\(\\) \\.exec ");
        request.setSamplePath("Preview.java");
        request.setSampleCode("class Preview {}");

        JavaDeepRulePreviewResponse response = service.preview(request);

        assertTrue(response.isSuccess());
        assertEquals(1, response.getFindingCount());
        assertEquals(1, response.getProvenFindingCount());
        assertEquals("preview-rules", response.getRulePackVersion());

        ArgumentCaptor<AnalysisRequest> captor = ArgumentCaptor.forClass(AnalysisRequest.class);
        verify(workerClient).preview(captor.capture());
        AnalysisRequest workerRequest = captor.getValue();
        assertEquals("JAVA_DEEP", workerRequest.getEngine());
        Map<String, Object> options = workerRequest.getAnalyzerOptions();
        assertTrue(options.containsKey(JavaDeepRulePackService.OPTION_RULE_PACK));
        List<Map<String, Object>> inline = (List<Map<String, Object>>) options.get("inlineTextArtifacts");
        assertEquals("Preview.java", inline.get(0).get("path"));
        assertEquals("class Preview {}", inline.get(0).get("content"));
    }

    @Test
    void rejectsPreviewWhenWorkerDisabled() {
        JavaDeepRulePackService rulePackService = mock(JavaDeepRulePackService.class);
        JavaDeepWorkerClient workerClient = mock(JavaDeepWorkerClient.class);
        JavaDeepRulePreviewService service = new JavaDeepRulePreviewService(
                rulePackService,
                new JavaDeepRuleFieldValidator(),
                workerClient);
        when(workerClient.remoteAvailable()).thenReturn(false);

        JavaDeepRulePreviewRequest request = new JavaDeepRulePreviewRequest();
        request.setPattern("Runtime\\.exec");
        request.setSampleCode("class Preview {}");

        assertThrows(IllegalStateException.class, () -> service.preview(request));
        assertFalse(workerClient.remoteAvailable());
    }
}
