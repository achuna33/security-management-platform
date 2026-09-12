package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * php-call-graph/v1 证据 envelope 的 Sanitizer 名单透传（§15.2）。
 */
class PhpFindingPersistenceServiceTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void sanitizedFindingCarriesEffectiveSanitizersInEnvelope() throws Exception {
        capturedEnvelope(FindingVerdict.SANITIZED, envelope -> {
            assertEquals("php-call-graph/v1", envelope.get("schemaVersion").asText());
            assertEquals("EFFECTIVE", envelope.get("sanitizerStatus").asText());
            assertEquals("htmlspecialchars", envelope.get("sanitizers").get(0).asText());
        });
    }

    @Test
    void provenFindingMarksSanitizersInsufficientInEnvelope() throws Exception {
        capturedEnvelope(FindingVerdict.PROVEN, envelope -> {
            assertEquals("INSUFFICIENT", envelope.get("sanitizerStatus").asText());
            assertEquals("htmlspecialchars", envelope.get("sanitizers").get(0).asText());
        });
    }

    @Test
    void findingWithoutSanitizersOmitsEnvelopeKeys() throws Exception {
        capturedEnvelope(FindingVerdict.PROVEN, null, envelope -> {
            assertNull(envelope.get("sanitizers"));
            assertNull(envelope.get("sanitizerStatus"));
        });
    }

    private interface EnvelopeAssertion {
        void assertEnvelope(JsonNode envelope) throws Exception;
    }

    private void capturedEnvelope(FindingVerdict verdict, EnvelopeAssertion assertion) throws Exception {
        capturedEnvelope(verdict, Arrays.asList("htmlspecialchars"), assertion);
    }

    private void capturedEnvelope(FindingVerdict verdict, java.util.List<String> sanitizers,
                                  EnvelopeAssertion assertion) throws Exception {
        FindingEvidencePersistenceService evidenceService = mock(FindingEvidencePersistenceService.class);
        PhpFindingPersistenceService service = new PhpFindingPersistenceService(evidenceService, objectMapper);

        UnifiedFinding.UnifiedFindingBuilder builder = UnifiedFinding.builder()
                .ruleCode("php-xss-raw-output")
                .type("XSS")
                .severity("low")
                .proofStatus(verdict)
                .confidenceScore(0.38D)
                .file("app/views/x.php")
                .line(4)
                .evidence(Collections.emptyList());
        if (sanitizers != null) {
            builder.sanitizers(sanitizers);
        }
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-1")
                .projectId(34L)
                .taskId(88L)
                .engine("PHP_SAST")
                .build();
        AnalysisResult result = AnalysisResult.completed("run-1", "PHP_SAST", "DEFAULT",
                Collections.<Long, java.util.List<Map<String, Object>>>emptyMap(), 10L);
        result.setFindings(Collections.singletonList(builder.build()));
        result.setCallGraph(callGraphStub());

        int saved = service.persist(request, result);

        assertEquals(1, saved);
        ArgumentCaptor<String> jsonCaptor = ArgumentCaptor.forClass(String.class);
        boolean persistVulnerability = verdict == FindingVerdict.PROVEN;
        verify(evidenceService).persist(eq("run-1"), any(UnifiedFinding.class), jsonCaptor.capture(),
                eq(persistVulnerability));
        assertion.assertEnvelope(objectMapper.readTree(jsonCaptor.getValue()));
    }

    private static Map<String, Object> callGraphStub() {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Collections.emptyList());
        graph.put("edges", Collections.emptyList());
        return graph;
    }
}
