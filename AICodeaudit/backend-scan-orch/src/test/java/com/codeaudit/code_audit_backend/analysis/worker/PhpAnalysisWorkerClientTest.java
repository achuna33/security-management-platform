package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.jsonPath;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

/**
 * PHP worker-v1 HTTP 客户端契约测试（对齐 GoDeepWorkerClient 交互形态）。
 */
class PhpAnalysisWorkerClientTest {

    private PhpWorkerProperties properties;
    private PhpAnalysisWorkerClient client;
    private RestTemplate restTemplate;
    private MockRestServiceServer server;

    @BeforeEach
    void setUp() {
        properties = new PhpWorkerProperties();
        properties.setHttpEnabled(true);
        properties.setHttpBaseUrl("http://php-worker:18087/");
        client = new PhpAnalysisWorkerClient(properties, new ObjectMapper());
        restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRemoteRestTemplateForTesting(restTemplate);
    }

    @Test
    void remoteAvailableRequiresEnabledAndBaseUrl() {
        assertTrue(client.remoteAvailable());
        properties.setHttpBaseUrl("");
        assertFalse(client.remoteAvailable());
        properties.setHttpBaseUrl("http://x/");
        properties.setHttpEnabled(false);
        assertFalse(client.remoteAvailable());
    }

    @Test
    void capabilitiesParsesWorkerV1Contract() {
        server.expect(requestTo("http://php-worker:18087/worker/v1/capabilities"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"contractVersion\":\"worker-v1\",\"engine\":\"PHP_SAST\","
                        + "\"language\":\"php\",\"capabilities\":"
                        + "[{\"id\":\"analysis.runs\",\"method\":\"POST\","
                        + "\"path\":\"/worker/v1/analysis-runs\",\"sync\":false}]}",
                        MediaType.APPLICATION_JSON));

        WorkerCapabilitiesResponse capabilities = client.capabilities();
        server.verify();
        assertNotNull(capabilities);
        assertEquals("worker-v1", capabilities.getContractVersion());
        assertEquals("php", capabilities.getLanguage());
        assertEquals("analysis.runs", capabilities.getCapabilities().get(0).getId());
    }

    @Test
    void capabilitiesUnreachableReturnsNull() {
        properties.setHttpEnabled(false);
        assertNull(client.capabilities());
    }

    @Test
    void analyzeRemoteSubmitsPollsAndCollectsFacts() {
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.analysisRunId").value("run-77"))
                .andExpect(jsonPath("$.artifactPath").exists())
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"COMPLETED\"}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs/run-77/result"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-77\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"COMPLETED\",\"facts\":{\"schemaVersion\":\"php-facts-v1\","
                        + "\"symbols\":[],\"routes\":[],\"calls\":[],\"findings\":[],\"parseErrors\":[]}}",
                        MediaType.APPLICATION_JSON));

        Map<String, Object> facts = client.analyzeRemote(request());
        server.verify();
        assertEquals("php-facts-v1", facts.get("schemaVersion"));
    }

    @Test
    void analyzeRemotePollsUntilTerminal() {
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-88\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"RUNNING\"}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs/run-88"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-88\",\"state\":\"COMPLETED\","
                        + "\"progressPercent\":100}", MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs/run-88/result"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-88\",\"state\":\"COMPLETED\","
                        + "\"facts\":{\"schemaVersion\":\"php-facts-v1\",\"findings\":[]}}",
                        MediaType.APPLICATION_JSON));

        Map<String, Object> facts = client.analyzeRemote(request());
        server.verify();
        assertEquals("php-facts-v1", facts.get("schemaVersion"));
    }

    @Test
    void analyzeRemoteFailedStateThrowsWithWorkerMessage() {
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs"))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-99\",\"engine\":\"PHP_SAST\","
                        + "\"state\":\"FAILED\",\"degradedReason\":\"project dir missing\"}",
                        MediaType.APPLICATION_JSON));

        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> client.analyzeRemote(request()));
        assertTrue(failure.getMessage().contains("FAILED"));
    }

    @Test
    void errorContractMappedToRemoteException() {
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs"))
                .andRespond(withStatus(org.springframework.http.HttpStatus.BAD_REQUEST)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("{\"success\":false,\"errorCode\":\"VALIDATION_FAILED\","
                                + "\"message\":\"artifactPath 必填\",\"retryable\":false,"
                                + "\"requestId\":\"req-1\"}"));

        PhpWorkerRemoteException failure = assertThrows(PhpWorkerRemoteException.class,
                () -> client.analyzeRemote(request()));
        assertEquals("VALIDATION_FAILED", failure.getErrorCode());
        assertEquals("artifactPath 必填", failure.getMessage());
        assertFalse(failure.isRetryable());
    }

    @Test
    void notFoundRunMappedFromErrorContract() {
        server.expect(requestTo("http://php-worker:18087/worker/v1/analysis-runs/ghost/result"))
                .andRespond(withStatus(org.springframework.http.HttpStatus.NOT_FOUND)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("{\"success\":false,\"errorCode\":\"NOT_FOUND\","
                                + "\"message\":\"analysisRun 不存在: ghost\",\"retryable\":false}"));

        PhpWorkerRemoteException failure = assertThrows(PhpWorkerRemoteException.class,
                () -> client.collectRemote("ghost"));
        assertEquals("NOT_FOUND", failure.getErrorCode());
    }

    @Test
    void outputCaptureTruncatesAndDumpsDiagnosticBeyondLimit() throws Exception {
        // §14.8：输出超过上限时截断保留头部、总量统计正确、现场可落盘
        byte[] payload = new byte[128 * 1024];
        java.util.Arrays.fill(payload, (byte) 'x');
        PhpAnalysisWorkerClient.ProcessOutputCapture capture =
                new PhpAnalysisWorkerClient.ProcessOutputCapture(
                        new java.io.ByteArrayInputStream(payload), 64 * 1024);
        Thread drain = new Thread(capture);
        drain.start();
        drain.join(5000);

        org.junit.jupiter.api.Assertions.assertTrue(capture.isTruncated());
        org.junit.jupiter.api.Assertions.assertEquals(64 * 1024, capture.body().getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
        org.junit.jupiter.api.Assertions.assertEquals(128 * 1024, capture.totalBytes());
        org.junit.jupiter.api.Assertions.assertTrue(capture.truncationNote().contains("131072"));
        java.nio.file.Path diagnostic = capture.dumpDiagnostic();
        org.junit.jupiter.api.Assertions.assertNotNull(diagnostic);
        org.junit.jupiter.api.Assertions.assertEquals(64 * 1024, java.nio.file.Files.size(diagnostic));
        java.nio.file.Files.deleteIfExists(diagnostic);
    }

    @org.junit.jupiter.api.Test
    void sanitizeRunIdCompliesWithWorkerContract() {
        // 平台 runId 形如 "taskId:ENGINE:revision"（冒号）——worker-v1 白名单 [A-Za-z0-9._-]（TODO-021 实机联调暴露）
        org.junit.jupiter.api.Assertions.assertEquals("183_PHP_SAST_latest",
                PhpAnalysisWorkerClient.sanitizeRunId("183:PHP_SAST:latest"));
        org.junit.jupiter.api.Assertions.assertEquals("run-77",
                PhpAnalysisWorkerClient.sanitizeRunId("run-77"));
        org.junit.jupiter.api.Assertions.assertNull(PhpAnalysisWorkerClient.sanitizeRunId(null));
    }

    private AnalysisRequest request() {
        return AnalysisRequest.builder()
                .analysisRunId("run-77")
                .taskId(9L)
                .projectId(34L)
                .engine("PHP_SAST")
                .language("php")
                .artifactPath("/data/task-77/source")
                .profile("default")
                .build();
    }
}
