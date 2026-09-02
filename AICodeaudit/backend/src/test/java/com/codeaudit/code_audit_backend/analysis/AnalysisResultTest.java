package com.codeaudit.code_audit_backend.analysis;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class AnalysisResultTest {

    @Test
    void keepsLegacyResultAndExposesMetrics() {
        Map<Long, List<Map<String, Object>>> legacy = new HashMap<Long, List<Map<String, Object>>>();
        legacy.put(10L, Arrays.asList(
                Collections.<String, Object>singletonMap("file", "Demo.java"),
                Collections.<String, Object>singletonMap("file", "Other.java")));
        legacy.put(20L, Collections.<Map<String, Object>>singletonList(
                Collections.<String, Object>singletonMap("file", "Sink.java")));

        AnalysisResult result = AnalysisResult.completed(
                "1:INTERNAL_FAST:latest",
                AnalysisEngineCodes.INTERNAL_FAST,
                AnalysisProfile.FAST.name(),
                legacy,
                42L);

        assertEquals(AnalysisState.COMPLETED, result.getState());
        assertEquals(AnalysisEngineCodes.INTERNAL_FAST, result.getRequestedEngine());
        assertEquals(AnalysisEngineCodes.INTERNAL_FAST, result.getEffectiveEngine());
        assertEquals(3, result.getMetrics().getCandidateFindingCount());
        assertEquals(2, result.getMetrics().getRuleGroupCount());
        assertNotNull(result.getLegacyRuleResults());
    }

    @Test
    void deserializesJavaDeepClasspathDiagnostics() throws Exception {
        String json = "{"
                + "\"analysisRunId\":\"run-1\","
                + "\"state\":\"COMPLETED\","
                + "\"artifacts\":{"
                + "\"effectiveClasspathMode\":\"artifact\","
                + "\"classpathResolutionStatus\":\"INCOMPLETE\","
                + "\"classpathFingerprint\":\"abc123\","
                + "\"classFileCount\":2,"
                + "\"jvmMethodCount\":7,"
                + "\"sampleJvmMethodSignatures\":[\"app.Main#run()V\"]},"
                + "\"warnings\":[{"
                + "\"code\":\"ANALYSIS_CLASSPATH_INCOMPLETE\","
                + "\"message\":\"missing dependency\","
                + "\"stage\":\"RESOLVE_CLASSPATH\","
                + "\"unresolvedClassCount\":1,"
                + "\"sampleUnresolvedClasses\":[\"missing.Dependency\"]}]}";
        ObjectMapper mapper = new MappingJackson2HttpMessageConverter().getObjectMapper();

        AnalysisResult result = mapper.readValue(json, AnalysisResult.class);

        assertEquals("INCOMPLETE", result.getArtifacts().getClasspathResolutionStatus());
        assertEquals(2, result.getArtifacts().getClassFileCount());
        assertEquals("app.Main#run()V", result.getArtifacts().getSampleJvmMethodSignatures().get(0));
        assertEquals(1, result.getWarnings().get(0).getUnresolvedClassCount());
        assertEquals("missing.Dependency", result.getWarnings().get(0).getSampleUnresolvedClasses().get(0));
    }

    @Test
    void deserializesJavaDeepHandleStatusAndNestedFinding() throws Exception {
        ObjectMapper mapper = new MappingJackson2HttpMessageConverter().getObjectMapper();

        AnalysisHandle handle = mapper.readValue(
                "{\"analysisRunId\":\"run-1\",\"engine\":\"JAVA_DEEP\",\"requestedEngine\":\"JAVA_DEEP\","
                        + "\"effectiveEngine\":\"JAVA_DEEP\",\"state\":\"QUEUED\"}",
                AnalysisHandle.class);
        AnalysisStatus status = mapper.readValue(
                "{\"analysisRunId\":\"run-1\",\"engine\":\"JAVA_DEEP\",\"requestedEngine\":\"JAVA_DEEP\","
                        + "\"effectiveEngine\":\"JAVA_DEEP\",\"degradedReason\":\"classpath incomplete\","
                        + "\"state\":\"RUNNING\",\"progressPercent\":50}",
                AnalysisStatus.class);
        AnalysisResult result = mapper.readValue(
                "{\"analysisRunId\":\"run-1\",\"engine\":\"JAVA_DEEP\",\"requestedEngine\":\"JAVA_DEEP\","
                        + "\"effectiveEngine\":\"JAVA_DEEP\",\"degradedReason\":\"classpath incomplete\","
                        + "\"state\":\"COMPLETED\","
                        + "\"metrics\":{\"elapsedMs\":12,\"candidateFindingCount\":1},"
                        + "\"findings\":[{\"findingKey\":\"key-1\",\"line\":7,"
                        + "\"evidence\":[{\"kind\":\"sink_match\",\"line\":7}]}]}",
                AnalysisResult.class);

        assertEquals(AnalysisState.QUEUED, handle.getState());
        assertEquals("JAVA_DEEP", handle.getRequestedEngine());
        assertEquals(50, status.getProgressPercent());
        assertEquals("JAVA_DEEP", status.getEffectiveEngine());
        assertEquals("classpath incomplete", status.getDegradedReason());
        assertEquals(12L, result.getMetrics().getElapsedMs());
        assertEquals("JAVA_DEEP", result.getRequestedEngine());
        assertEquals("JAVA_DEEP", result.getEffectiveEngine());
        assertEquals("classpath incomplete", result.getDegradedReason());
        assertEquals("sink_match", result.getFindings().get(0).getEvidence().get(0).getKind());
    }
}
