package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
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
                .confidenceScore(0.40D)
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

    @Test
    void provenTwoEntryReachProjectsWinnerAndChains() throws Exception {
        PhpFindingPersistenceService service = newService();
        UnifiedFinding finding = provenSqli()
                .evidence(Collections.<EvidenceStep>emptyList())
                .entryReach(Arrays.asList(
                        reach("file", "php:vul/sqli/sqli.php#file-scope",
                                "php:vul/sqli/sqli.php#insert",
                                "php:vul/sqli/sqli.php#file-scope",
                                "php:vul/sqli/sqli.php#insert"),
                        reach("file", "php:vul/sqli/sqli.php#insert",
                                "php:vul/sqli/sqli.php#insert",
                                "php:vul/sqli/sqli.php#insert")))
                .build();

        JsonNode envelope = objectMapper.readTree(service.toFindingCallGraphJson(sqliGraph(), finding));
        assertEquals("php-call-graph/v1", envelope.get("schemaVersion").asText());
        assertEquals("php", envelope.get("language").asText());
        assertTrue(envelope.get("workerGraph").get("nodes").isArray());
        assertTrue(envelope.get("workerGraph").get("nodes").get(0).isObject());
        assertEquals("php0->php1", envelope.get("relationship").asText());
        assertEquals("php:vul/sqli/sqli.php#file-scope",
                envelope.get("php0").get("properties").get("logicalId").asText());
        assertEquals("1", envelope.get("php0").get("properties").get("line").asText());
        assertEquals("file", envelope.get("php0").get("properties").get("entryType").asText());
        assertEquals("48", envelope.get("php1").get("properties").get("line").asText());
        JsonNode mapper = envelope.get("mapperCallerGraph");
        assertEquals("mapper-caller-graph/v1", mapper.get("schemaVersion").asText());
        assertEquals(2, mapper.get("chains").size());
        assertEquals(2, mapper.get("pathCount").asInt());
        assertEquals(8, mapper.get("limit").asInt());
        assertFalse(mapper.get("truncated").asBoolean());
        Iterator<String> fields = mapper.fieldNames();
        List<String> names = new ArrayList<String>();
        while (fields.hasNext()) {
            names.add(fields.next());
        }
        assertEquals(Arrays.asList("schemaVersion", "pathCount", "limit", "truncated", "chains"), names);
        assertEquals("php0->php1", mapper.get("chains").get(0).get("relationship").asText());
        assertEquals("php0", mapper.get("chains").get(1).get("relationship").asText());
    }

    @Test
    void equalLengthTiePicksSmallerPathKey() throws Exception {
        PhpFindingPersistenceService service = newService();
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Arrays.asList(
                node("php:b.php#bar", "bar", "b.php", 2),
                node("php:a.php#foo", "foo", "a.php", 1),
                node("php:s.php#sink", "sink", "s.php", 9)));
        graph.put("edges", Collections.emptyList());
        UnifiedFinding finding = UnifiedFinding.builder()
                .ruleCode("php-xss-raw-output")
                .type("XSS")
                .severity("low")
                .proofStatus(FindingVerdict.PROVEN)
                .file("s.php")
                .line(9)
                .entryReach(Arrays.asList(
                        reach("file", "php:b.php#bar", "php:s.php#sink",
                                "php:b.php#bar", "php:s.php#sink"),
                        reach("file", "php:a.php#foo", "php:s.php#sink",
                                "php:a.php#foo", "php:s.php#sink")))
                .evidence(Collections.<EvidenceStep>emptyList())
                .build();
        JsonNode envelope = objectMapper.readTree(service.toFindingCallGraphJson(graph, finding));
        assertEquals("php:a.php#foo",
                envelope.get("php0").get("properties").get("logicalId").asText());
    }

    @Test
    void evidenceWithoutLogicalIdStillProjectsEntryReach() throws Exception {
        PhpFindingPersistenceService service = newService();
        UnifiedFinding finding = provenSqli()
                .evidence(Collections.singletonList(EvidenceStep.builder()
                        .kind("source").file("vul/sqli/sqli.php").line(3).build()))
                .entryReach(Collections.singletonList(
                        reach("file", "php:vul/sqli/sqli.php#file-scope",
                                "php:vul/sqli/sqli.php#insert",
                                "php:vul/sqli/sqli.php#file-scope",
                                "php:vul/sqli/sqli.php#insert")))
                .build();
        JsonNode envelope = objectMapper.readTree(service.toFindingCallGraphJson(sqliGraph(), finding));
        assertEquals("php0->php1", envelope.get("relationship").asText());
        assertEquals(2, envelope.get("relationship").asText().split("->").length);
    }

    @Test
    void candidateSinkInGraphIsSingleNodeWithoutChains() throws Exception {
        PhpFindingPersistenceService service = newService();
        UnifiedFinding finding = UnifiedFinding.builder()
                .ruleCode("php-xss-raw-output")
                .type("XSS")
                .severity("low")
                .proofStatus(FindingVerdict.CANDIDATE)
                .file("vul/sqli/sqli.php")
                .line(48)
                .evidence(Collections.singletonList(EvidenceStep.builder()
                        .kind("sink")
                        .logicalId("php:vul/sqli/sqli.php#insert")
                        .line(48)
                        .build()))
                .build();
        JsonNode envelope = objectMapper.readTree(service.toFindingCallGraphJson(sqliGraph(), finding));
        assertEquals("php0", envelope.get("relationship").asText());
        assertNull(envelope.get("mapperCallerGraph"));
        assertFalse(envelope.has("php1"));
    }

    @Test
    void candidateSinkMissingFromGraphOmitsRelationship() throws Exception {
        PhpFindingPersistenceService service = newService();
        UnifiedFinding finding = UnifiedFinding.builder()
                .ruleCode("php-xss-raw-output")
                .type("XSS")
                .proofStatus(FindingVerdict.CANDIDATE)
                .file("missing.php")
                .line(1)
                .evidence(Collections.singletonList(EvidenceStep.builder()
                        .kind("sink")
                        .logicalId("php:missing.php#nope")
                        .build()))
                .build();
        JsonNode envelope = objectMapper.readTree(service.toFindingCallGraphJson(sqliGraph(), finding));
        assertNull(envelope.get("relationship"));
        assertEquals("php-call-graph/v1", envelope.get("schemaVersion").asText());
        assertNull(envelope.get("mapperCallerGraph"));
    }

    @Test
    void provenEmptyEntryReachFallsBackToSinkNodeWithoutFabricatedRoute() throws Exception {
        PhpFindingPersistenceService service = newService();
        UnifiedFinding finding = provenSqli()
                .entryReach(Collections.<Map<String, Object>>emptyList())
                .evidence(Collections.singletonList(EvidenceStep.builder()
                        .kind("sink")
                        .logicalId("php:vul/sqli/sqli.php#insert")
                        .line(48)
                        .build()))
                .build();
        JsonNode envelope = objectMapper.readTree(service.toFindingCallGraphJson(sqliGraph(), finding));
        assertEquals("php0", envelope.get("relationship").asText());
        assertNull(envelope.get("mapperCallerGraph"));
        assertNull(envelope.get("php0").get("properties").get("routeUri"));
        assertNull(envelope.get("php0").get("properties").get("entryType"));
    }

    @Test
    void applyDefaultsDoesNotInvent065Confidence() {
        FindingEvidencePersistenceService evidenceService = mock(FindingEvidencePersistenceService.class);
        PhpFindingPersistenceService service = new PhpFindingPersistenceService(evidenceService, objectMapper);
        UnifiedFinding finding = UnifiedFinding.builder()
                .ruleCode("php-xss-raw-output")
                .type("XSS")
                .proofStatus(FindingVerdict.CANDIDATE)
                .file("a.php")
                .line(1)
                .build();
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-1")
                .projectId(1L)
                .taskId(2L)
                .engine("PHP_SAST")
                .build();
        AnalysisResult result = AnalysisResult.completed("run-1", "PHP_SAST", "DEFAULT",
                Collections.<Long, java.util.List<Map<String, Object>>>emptyMap(), 10L);
        result.setFindings(Collections.singletonList(finding));
        result.setCallGraph(callGraphStub());
        service.persist(request, result);
        ArgumentCaptor<UnifiedFinding> captor = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(evidenceService).persist(eq("run-1"), captor.capture(), anyString(), eq(true));
        assertNull(captor.getValue().getConfidenceScore());
    }

    private PhpFindingPersistenceService newService() {
        return new PhpFindingPersistenceService(mock(FindingEvidencePersistenceService.class), objectMapper);
    }

    private static UnifiedFinding.UnifiedFindingBuilder provenSqli() {
        return UnifiedFinding.builder()
                .ruleCode("php-sql-injection-raw-query")
                .type("SQL_INJECTION")
                .severity("high")
                .proofStatus(FindingVerdict.PROVEN)
                .file("vul/sqli/sqli.php")
                .line(48);
    }

    private static Map<String, Object> reach(String entryType, String entryLid, String sinkLid, String... nodes) {
        Map<String, Object> reach = new LinkedHashMap<String, Object>();
        reach.put("entryType", entryType);
        reach.put("entryLogicalId", entryLid);
        reach.put("sinkLogicalId", sinkLid);
        reach.put("depth", Integer.valueOf(Math.max(0, nodes.length - 1)));
        reach.put("nodes", Arrays.asList(nodes));
        reach.put("polymorphic", Boolean.FALSE);
        return reach;
    }

    private static Map<String, Object> sqliGraph() {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Arrays.asList(
                node("php:vul/sqli/sqli.php#file-scope", "file-scope", "vul/sqli/sqli.php", 1),
                node("php:vul/sqli/sqli.php#insert", "insert", "vul/sqli/sqli.php", 42)));
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("from", "php:vul/sqli/sqli.php#file-scope");
        edge.put("to", "php:vul/sqli/sqli.php#insert");
        graph.put("edges", Collections.singletonList(edge));
        return graph;
    }

    private static Map<String, Object> node(String logicalId, String name, String file, int startLine) {
        Map<String, Object> n = new LinkedHashMap<String, Object>();
        n.put("logicalId", logicalId);
        n.put("name", name);
        n.put("className", file);
        n.put("signature", logicalId);
        n.put("language", "php");
        n.put("file", file);
        n.put("startLine", Integer.valueOf(startLine));
        return n;
    }

    private static Map<String, Object> callGraphStub() {
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Collections.emptyList());
        graph.put("edges", Collections.emptyList());
        return graph;
    }
}
