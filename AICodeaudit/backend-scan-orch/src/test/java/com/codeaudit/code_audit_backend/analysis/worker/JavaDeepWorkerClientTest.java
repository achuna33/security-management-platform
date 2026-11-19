package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpMethod;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.HttpServerErrorException;
import org.springframework.web.client.RestTemplate;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import org.springframework.http.MediaType;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

/**
 * JAVA_DEEP worker 客户端通道失败落盘测试：HTTP 提交失败也必须写入 task-<taskId>.log。
 */
class JavaDeepWorkerClientTest {

    @TempDir
    Path tempDir;

    private JavaDeepWorkerProperties properties;
    private JavaDeepWorkerClient client;
    private WorkerLogStore store;
    private RestTemplate restTemplate;
    private MockRestServiceServer server;

    @BeforeEach
    void setUp() {
        properties = new JavaDeepWorkerProperties();
        properties.setEnabled(true);
        properties.setEndpoint("http://java-analysis-worker:18083/");
        store = WorkerLogStore.forDirectory(tempDir.resolve("java-worker-logs-test").toString());
        client = new JavaDeepWorkerClient(properties, store);
        restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRestTemplateForTesting(restTemplate);
    }

    @Test
    void submitFailureWritesChannelFailureSegment() {
        server.expect(requestTo("http://java-analysis-worker:18083/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withServerError());

        // 提交失败无 runId 可拉日志，但失败本身必须落盘（taskId=13 → task-13.log）
        assertThrows(HttpServerErrorException.class, () -> client.submit(request()));

        String content = store.read(WorkerLogStore.OWNER_TASK, "13", 100).get().getContent();
        assertTrue(content.contains("=== engine=JAVA_DEEP source=submit ==="));
        assertTrue(content.contains("HTTP worker 提交失败"));
        assertTrue(content.contains("java-analysis-worker:18083"));
    }

    @Test
    void collectPreservesIndependentResourceFactsAcrossTypedHttpClient() throws Exception {
        String actual = System.getProperty("authz.java.business.fixtureDir");
        Path fixture = actual == null ? Paths.get("..", "contracts", "worker-v1", "fixtures", "analysis-result.business-relations.json")
                : Paths.get(actual, "worker-result.json");
        server.expect(requestTo("http://java-analysis-worker:18083/worker/v1/analysis-runs/business-result/result"))
                .andExpect(method(HttpMethod.GET)).andRespond(withSuccess(new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8), MediaType.APPLICATION_JSON));
        com.codeaudit.code_audit_backend.analysis.AnalysisResult result = client.collect("business-result");
        assertEquals("business-relation-graph/1", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals("PARTIAL", result.getBusinessRelationFacts().get("completeness"));
        assertEquals(actual == null ? 0 : 1, ((java.util.List<?>) result.getBusinessRelationFacts().get("resources")).size());
        server.verify();
    }

    @Test
    void collectPreservesActualValueFactsAcrossTypedHttpClient() throws Exception {
        String actual = System.getProperty("authz.java.values.fixtureDir");
        Path fixture = actual == null ? Paths.get("..", "contracts", "worker-v1", "fixtures", "analysis-result.business-values.json")
                : Paths.get(actual, "worker-result.json");
        server.expect(requestTo("http://java-analysis-worker:18083/worker/v1/analysis-runs/value-result/result"))
                .andExpect(method(HttpMethod.GET)).andRespond(withSuccess(new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8), MediaType.APPLICATION_JSON));
        com.codeaudit.code_audit_backend.analysis.AnalysisResult result = client.collect("value-result");
        assertEquals("business-relation-graph/2", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(actual == null ? 0 : 10, ((java.util.List<?>) result.getBusinessRelationFacts().get("values")).size());
        assertEquals(actual == null ? 0 : 2, ((java.util.List<?>) result.getBusinessRelationFacts().get("keyBindings")).size());
        server.verify();
    }

    @Test
    void collectPreservesActualControlFactsAcrossTypedHttpClient() throws Exception {
        String actual = System.getProperty("authz.java.controls.fixtureDir");
        Path fixture = actual == null ? Paths.get("..", "contracts", "worker-v1", "fixtures", "analysis-result.business-controls.json")
                : Paths.get(actual, "worker-result.json");
        server.expect(requestTo("http://java-analysis-worker:18083/worker/v1/analysis-runs/control-result/result"))
                .andExpect(method(HttpMethod.GET)).andRespond(withSuccess(new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8), MediaType.APPLICATION_JSON));
        com.codeaudit.code_audit_backend.analysis.AnalysisResult result = client.collect("control-result");
        assertEquals("business-relation-graph/3", result.getBusinessRelationFacts().get("schemaVersion"));
        assertEquals(actual == null ? 0 : 2, ((java.util.List<?>) result.getBusinessRelationFacts().get("predicates")).size());
        assertEquals(actual == null ? 0 : 2, ((java.util.List<?>) result.getBusinessRelationFacts().get("controlBindings")).size());
        server.verify();
    }

    @Test
    void collectPreservesActualPredicateInputsAcrossTypedHttpClient() throws Exception {
        String actual = System.getProperty("authz.java.inputs.fixtureDir");
        Path fixture = actual == null ? Paths.get("..", "contracts", "worker-v1", "fixtures", "analysis-result.business-inputs.json")
                : Paths.get(actual, "worker-result.json");
        server.expect(requestTo("http://java-analysis-worker:18083/worker/v1/analysis-runs/input-result/result"))
                .andExpect(method(HttpMethod.GET)).andRespond(withSuccess(new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8), MediaType.APPLICATION_JSON));
        com.codeaudit.code_audit_backend.analysis.AnalysisResult result = client.collect("input-result");
        assertEquals("business-relation-graph/4", result.getBusinessRelationFacts().get("schemaVersion"));
        java.util.List<?> predicates = (java.util.List<?>) result.getBusinessRelationFacts().get("predicates");
        assertEquals(actual == null ? 0 : 2, predicates.size());
        if (actual != null) assertEquals(1, ((java.util.List<?>) ((java.util.Map<?, ?>) predicates.get(0)).get("inputs")).size());
        server.verify();
    }

    private AnalysisRequest request() {
        return AnalysisRequest.builder()
                .taskId(13L)
                .analysisRunId("13:JAVA_DEEP:main")
                .build();
    }
}
