package com.codeaudit.javaanalysisworker.controller;

import com.codeaudit.javaanalysisworker.dto.AnalysisHandle;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import com.codeaudit.javaanalysisworker.dto.AnalysisStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "java-analysis-worker.admin-token=",
                "java-analysis-worker.max-concurrent-runs=1",
                "java-analysis-worker.queue-capacity=4"
        })
class JavaAnalysisWorkerControllerTest {

    @Autowired
    private TestRestTemplate restTemplate;

    @TempDir
    Path tempDir;

    @Test
    void submitQueryAndCollectResultOverHttp() throws Exception {
        Path source = tempDir.resolve("Demo.java");
        Files.write(source, Arrays.asList(
                "class Demo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("http-test-java-deep");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        ResponseEntity<AnalysisHandle> submit = restTemplate.postForEntity(
                "/worker/v1/analysis-runs",
                request,
                AnalysisHandle.class);
        assertEquals(HttpStatus.OK, submit.getStatusCode());
        assertNotNull(submit.getBody());
        assertEquals(AnalysisState.QUEUED, submit.getBody().getState());

        AnalysisStatus status = waitForCompletion(request.getAnalysisRunId());
        assertEquals(AnalysisState.COMPLETED, status.getState());
        assertNotNull(status.getSubmittedAt());
        assertNotNull(status.getStartedAt());
        assertNotNull(status.getCompletedAt());

        ResponseEntity<AnalysisResult> result = restTemplate.getForEntity(
                "/worker/v1/analysis-runs/{id}/result",
                AnalysisResult.class,
                request.getAnalysisRunId());
        assertEquals(HttpStatus.OK, result.getStatusCode());
        assertNotNull(result.getBody());
        assertEquals(1, result.getBody().getMetrics().getCandidateFindingCount());
        assertNotNull(result.getBody().getCallGraph());
        assertEquals("java-source-call-graph/1", result.getBody().getCallGraph().get("schemaVersion"));
        List<?> nodes = (List<?>) result.getBody().getCallGraph().get("nodes");
        assertEquals(1, nodes.size());
        assertNotNull(((Map<?, ?>) nodes.get(0)).get("sourceBoundary"));
        assertEquals("PARTIAL", result.getBody().getCallGraph().get("completeness"));
        assertNotNull(result.getBody().getBusinessRelationFacts());
        assertEquals("business-relation-graph/4", result.getBody().getBusinessRelationFacts().get("schemaVersion"));
        assertNotNull(result.getBody().getBusinessRelationFacts().get("values"));
        assertNotNull(result.getBody().getBusinessRelationFacts().get("keyBindings"));
        assertEquals("PARTIAL", result.getBody().getBusinessRelationFacts().get("completeness"));
    }

    @Test
    void previewsRuleWithInlineSampleOverHttp() {
        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("http-preview-java-deep");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        Map<String, Object> options = rulePackOptions();
        Map<String, Object> inline = new HashMap<String, Object>();
        inline.put("path", "Preview.java");
        inline.put("content",
                "class Preview {\n"
                        + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                        + "    String cmd = request.getParameter(\"cmd\");\n"
                        + "    Runtime.getRuntime().exec(cmd);\n"
                        + "  }\n"
                        + "}");
        options.put("inlineTextArtifacts", Collections.singletonList(inline));
        request.setAnalyzerOptions(options);

        ResponseEntity<AnalysisResult> result = restTemplate.postForEntity(
                "/worker/v1/rule-preview",
                request,
                AnalysisResult.class);

        assertEquals(HttpStatus.OK, result.getStatusCode());
        assertNotNull(result.getBody());
        assertEquals(1, result.getBody().getMetrics().getCandidateFindingCount());
        assertTrue(((List<?>) result.getBody().getCallGraph().get("nodes")).isEmpty());
        assertTrue(result.getBody().getCallGraph().get("discoveryDebts").toString()
                .contains("SOURCE_BYTES_UNAVAILABLE_OR_PARTIAL:Preview.java"));
    }

    @Test
    void realRepositoryValuesAreReturnedOverWorkerHttp() throws Exception {
        Files.writeString(tempDir.resolve("Order.java"), "import jakarta.persistence.Entity; import jakarta.persistence.Id; @Entity class Order { @Id Long id; }");
        Files.writeString(tempDir.resolve("Repository.java"), "import org.springframework.data.jpa.repository.JpaRepository; interface Repository extends JpaRepository<Order,Long> {}");
        Files.writeString(tempDir.resolve("Handler.java"), "class Handler { Repository repository; Object load(Long id,boolean allowed) { if(!allowed)return null; Long selected=id; return repository.findById(selected); } }");
        AnalysisRequest request = new AnalysisRequest(); request.setAnalysisRunId("http-test-java-values");
        request.setEngine("JAVA_DEEP"); request.setProfile("DEEP"); request.setArtifactPath(tempDir.toString()); request.setAnalyzerOptions(rulePackOptions());
        ResponseEntity<AnalysisHandle> submitted = restTemplate.postForEntity("/worker/v1/analysis-runs", request, AnalysisHandle.class);
        assertEquals(HttpStatus.OK, submitted.getStatusCode());
        assertEquals(AnalysisState.COMPLETED, waitForCompletion(request.getAnalysisRunId()).getState());
        AnalysisResult result = restTemplate.getForObject("/worker/v1/analysis-runs/{id}/result", AnalysisResult.class, request.getAnalysisRunId());
        assertNotNull(result); assertEquals("java-analysis-worker-0.21.0", result.getAnalyzerVersion());
        Map<String, Object> facts = result.getBusinessRelationFacts(); assertEquals("business-relation-graph/4", facts.get("schemaVersion"));
        List<?> operations = (List<?>) facts.get("operations"); List<?> bindings = (List<?>) facts.get("keyBindings");
        assertEquals(1, operations.size()); assertEquals(1, bindings.size());
        assertTrue(((List<?>) facts.get("values")).stream().anyMatch(value -> "COPY".equals(((Map<?, ?>) value).get("kind"))));
        assertEquals("PRIMARY_KEY_ARGUMENT", ((Map<?, ?>) bindings.get(0)).get("role"));
        assertEquals("DECLARED_ARGUMENT_ROLE", ((Map<?, ?>) bindings.get(0)).get("resolution"));
        List<?> controls = (List<?>) facts.get("controlBindings");
        assertEquals(1, controls.size()); assertEquals(1, ((List<?>) facts.get("predicates")).size());
        assertEquals("GUARD_FALLTHROUGH", ((Map<?, ?>) controls.get(0)).get("kind"));
        assertEquals("FALSE", ((Map<?, ?>) controls.get(0)).get("requiredOutcome"));
        assertEquals("WORKER_REPORTED_STRUCTURAL", ((Map<?, ?>) controls.get(0)).get("resolution"));
        Map<?, ?> predicate = (Map<?, ?>) ((List<?>) facts.get("predicates")).get(0);
        assertEquals("WORKER_REPORTED_LEXICAL", predicate.get("inputResolution"));
        assertEquals(1, ((List<?>) predicate.get("inputs")).size());
        assertNull(predicate.get("inputReasonCode"));
        assertEquals("WORKER_REPORTED_LEXICAL", ((Map<?, ?>) operations.get(0)).get("argumentBindingResolution"));
        assertEquals("PARTIAL", facts.get("completeness"));
    }

    private AnalysisStatus waitForCompletion(String analysisRunId) throws InterruptedException {
        for (int i = 0; i < 50; i++) {
            ResponseEntity<AnalysisStatus> response = restTemplate.getForEntity(
                    "/worker/v1/analysis-runs/{id}",
                    AnalysisStatus.class,
                    analysisRunId);
            assertEquals(HttpStatus.OK, response.getStatusCode());
            AnalysisStatus status = response.getBody();
            if (status != null && (status.getState() == AnalysisState.COMPLETED
                    || status.getState() == AnalysisState.FAILED
                    || status.getState() == AnalysisState.CANCELLED)) {
                return status;
            }
            Thread.sleep(100L);
        }
        return restTemplate.getForObject("/worker/v1/analysis-runs/{id}", AnalysisStatus.class, analysisRunId);
    }

    private Map<String, Object> rulePackOptions() {
        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", "sast:1001");
        rule.put("name", "命令执行");
        rule.put("severity", "HIGH");
        rule.put("type", "command_injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sinkPatterns", Collections.singletonList("Runtime\\.getRuntime\\(\\)\\.exec"));

        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "test-pack");
        rulePack.put("rules", Collections.singletonList(rule));

        Map<String, Object> options = new HashMap<String, Object>();
        options.put("rulePack", rulePack);
        return options;
    }
}
