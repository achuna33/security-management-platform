package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.dto.GoDeepRulePreviewRequest;
import com.codeaudit.code_audit_backend.dto.GoDeepRulePreviewResponse;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class GoDeepRulePreviewServiceTest {

    private GoDeepWorkerClient workerClient;
    private GoDeepRulePreviewService service;

    @BeforeEach
    void setUp() {
        workerClient = mock(GoDeepWorkerClient.class);
        service = new GoDeepRulePreviewService(
                new GoDeepRulePackService(mock(SastRuleService.class)),
                new GoDeepRuleFieldValidator(),
                workerClient);
    }

    @Test
    void preview_buildsInlineArtifactRequestAndMapsFindings() {
        when(workerClient.remoteAvailable()).thenReturn(true);
        AnalysisResult workerResult = AnalysisResult.completed(
                "preview:GO_DEEP:1", "GO_DEEP", "DEEP",
                Collections.<Long, java.util.List<java.util.Map<String, Object>>>emptyMap(), 12L);
        workerResult.setFindings(new ArrayList<UnifiedFinding>(Collections.singletonList(
                UnifiedFinding.builder()
                        .ruleCode("go-custom-gorm-raw")
                        .title("GORM raw SQL")
                        .severity("HIGH")
                        .file("Preview.go")
                        .line(9)
                        .proofStatus(FindingVerdict.PROVEN)
                        .build())));
        workerResult.setWarnings(new ArrayList<>());
        when(workerClient.preview(any(AnalysisRequest.class))).thenReturn(workerResult);

        GoDeepRulePreviewResponse response = service.preview(sampleRequest());

        assertTrue(response.isSuccess());
        assertEquals(1, response.getFindingCount());
        assertEquals(1, response.getProvenFindingCount());
        assertEquals(0, response.getCandidateFindingCount());
        assertEquals("Preview.go", response.getFindings().get(0).get("file"));

        ArgumentCaptor<AnalysisRequest> captor = ArgumentCaptor.forClass(AnalysisRequest.class);
        org.mockito.Mockito.verify(workerClient).preview(captor.capture());
        AnalysisRequest sent = captor.getValue();
        assertEquals("GO_DEEP", sent.getEngine());
        java.util.Map<String, Object> options = sent.getAnalyzerOptions();
        assertTrue(options.containsKey("rulePack"));
        java.util.List<?> inline = (java.util.List<?>) options.get("inlineTextArtifacts");
        assertEquals(1, inline.size());
        assertEquals("Preview.go",
                ((java.util.Map<?, ?>) inline.get(0)).get("path"));
        GoDeepRulePack pack = (GoDeepRulePack) options.get("rulePack");
        assertEquals(1, pack.getRules().size());
        assertEquals("go-custom-gorm-raw", pack.getRules().get(0).getRuleCode());
        assertTrue(pack.getRules().get(0).getSinkPatterns().contains("\\.Raw\\s*\\("));
    }

    @Test
    void preview_rejectsMissingSampleCode() {
        when(workerClient.remoteAvailable()).thenReturn(true);
        GoDeepRulePreviewRequest request = sampleRequest();
        request.setSampleCode("  ");

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> service.preview(request));
        assertTrue(error.getMessage().contains("样例代码"));
    }

    @Test
    void preview_rejectsNonRe2SinkBeforeHittingWorker() {
        when(workerClient.remoteAvailable()).thenReturn(true);
        GoDeepRulePreviewRequest request = sampleRequest();
        request.setMethodSinkPattern("(?=select).*");

        assertThrows(IllegalArgumentException.class, () -> service.preview(request));
        org.mockito.Mockito.verify(workerClient, org.mockito.Mockito.never()).preview(any());
    }

    @Test
    void preview_failsWhenWorkerUnavailable() {
        when(workerClient.remoteAvailable()).thenReturn(false);
        assertThrows(IllegalStateException.class, () -> service.preview(sampleRequest()));
    }

    private GoDeepRulePreviewRequest sampleRequest() {
        GoDeepRulePreviewRequest request = new GoDeepRulePreviewRequest();
        request.setRuleName("GORM raw SQL 试跑");
        request.setSeverity("HIGH");
        request.setRuleType("SQL_INJECTION");
        request.setPattern("go-custom-gorm-raw");
        request.setMethodSinkPattern("\\.Raw\\s*\\(");
        request.setSamplePath("Preview.go");
        request.setSampleCode("package preview\n\nfunc Handler() {\n\tdb.Raw(query)\n}\n");
        return request;
    }
}
