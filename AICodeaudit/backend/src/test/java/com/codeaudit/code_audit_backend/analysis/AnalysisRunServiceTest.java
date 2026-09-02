package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AnalysisRunServiceTest {

    @Mock
    private AnalysisRunRepository analysisRunRepository;

    @Test
    void startStoresRequestedAndEffectiveEngine() {
        AnalysisRunService analysisRunService = new AnalysisRunService(analysisRunRepository, new ObjectMapper());
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-1")
                .projectId(7L)
                .taskId(42L)
                .revision("main")
                .engine(AnalysisEngineCodes.JAVA_DEEP)
                .profile(AnalysisProfile.DEEP.name())
                .artifactSha256("abc")
                .modelPackVersion("rules-v1")
                .baselineRunId("baseline")
                .build();
        when(analysisRunRepository.findByAnalysisRunId("run-1")).thenReturn(Optional.empty());
        when(analysisRunRepository.save(any(AnalysisRun.class))).thenAnswer(invocation -> invocation.getArgument(0));

        AnalysisRun run = analysisRunService.start(request, AnalysisEngineCodes.INTERNAL);

        assertEquals(AnalysisEngineCodes.JAVA_DEEP, run.getRequestedEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL, run.getEffectiveEngine());
        assertNull(run.getDegradedReason());
        assertEquals(AnalysisEngineCodes.INTERNAL, run.getEngine());
        verify(analysisRunRepository).save(any(AnalysisRun.class));
    }

    @Test
    void completeStoresProvenanceAndDegradedReason() {
        AnalysisRunService analysisRunService = new AnalysisRunService(analysisRunRepository, new ObjectMapper());
        AnalysisRun run = new AnalysisRun();
        run.setAnalysisRunId("run-1");
        run.setEngine(AnalysisEngineCodes.JAVA_DEEP);
        run.setRequestedEngine(AnalysisEngineCodes.JAVA_DEEP);
        run.setEffectiveEngine(AnalysisEngineCodes.JAVA_DEEP);
        when(analysisRunRepository.findByAnalysisRunId("run-1")).thenReturn(Optional.of(run));
        when(analysisRunRepository.save(any(AnalysisRun.class))).thenAnswer(invocation -> invocation.getArgument(0));

        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-1")
                .completeness(AnalysisCompleteness.PARTIAL)
                .engine(AnalysisEngineCodes.INTERNAL)
                .requestedEngine(AnalysisEngineCodes.JAVA_DEEP)
                .effectiveEngine(AnalysisEngineCodes.INTERNAL)
                .degradedReason("worker unavailable")
                .warnings(Collections.singletonList(AnalysisWarning.builder()
                        .code("JAVA_DEEP_COMPAT_FALLBACK")
                        .message("worker unavailable")
                        .build()))
                .build();

        analysisRunService.complete(result);

        ArgumentCaptor<AnalysisRun> captor = ArgumentCaptor.forClass(AnalysisRun.class);
        verify(analysisRunRepository).save(captor.capture());
        AnalysisRun saved = captor.getValue();
        assertEquals(AnalysisEngineCodes.JAVA_DEEP, saved.getRequestedEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL, saved.getEffectiveEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL, saved.getEngine());
        assertEquals("worker unavailable", saved.getDegradedReason());
        assertEquals(AnalysisCompleteness.PARTIAL, saved.getCompletenessStatus());
    }
}
