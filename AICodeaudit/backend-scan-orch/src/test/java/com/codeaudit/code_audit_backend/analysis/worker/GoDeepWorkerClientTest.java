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
 * GO_DEEP worker 客户端通道失败落盘测试：HTTP 提交失败也必须写入 task-<taskId>.log。
 */
class GoDeepWorkerClientTest {

    @TempDir
    Path tempDir;

    private GoDeepWorkerProperties properties;
    private GoDeepWorkerClient client;
    private WorkerLogStore store;
    private RestTemplate restTemplate;
    private MockRestServiceServer server;

    @BeforeEach
    void setUp() {
        properties = new GoDeepWorkerProperties();
        properties.setEnabled(true);
        properties.setEndpoint("http://go-analysis-worker:18085/");
        store = WorkerLogStore.forDirectory(tempDir.resolve("go-worker-logs-test").toString());
        client = new GoDeepWorkerClient(properties, store);
        restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRestTemplateForTesting(restTemplate);
    }

    @Test
    void submitFailureWritesChannelFailureSegment() {
        server.expect(requestTo("http://go-analysis-worker:18085/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withServerError());

        // 提交失败无 runId 可拉日志，但失败本身必须落盘（taskId=12 → task-12.log）
        assertThrows(HttpServerErrorException.class, () -> client.submit(request()));

        String content = store.read(WorkerLogStore.OWNER_TASK, "12", 100).get().getContent();
        assertTrue(content.contains("=== engine=GO_DEEP source=submit ==="));
        assertTrue(content.contains("HTTP worker 提交失败"));
        assertTrue(content.contains("go-analysis-worker:18085"));
    }

    private AnalysisRequest request() {
        return AnalysisRequest.builder()
                .taskId(12L)
                .analysisRunId("12:GO_DEEP:main")
                .build();
    }
}
