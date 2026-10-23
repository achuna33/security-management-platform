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

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;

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

    private AnalysisRequest request() {
        return AnalysisRequest.builder()
                .taskId(13L)
                .analysisRunId("13:JAVA_DEEP:main")
                .build();
    }
}
