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

    // 回归（线上 task-420/421/422 事故）：提交成功后轮询 GET 失败（worker 崩溃重启
    // conn refused / run 状态丢失 404）曾完全不留痕，任务日志抽屉呈"无日志"空态。
    @Test
    void pollFailureWritesChannelFailureSegment() {
        server.expect(requestTo("http://go-analysis-worker:18085/worker/v1/analysis-runs/12_GO_DEEP_main"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withServerError());

        assertThrows(HttpServerErrorException.class,
                () -> client.collectBlocking("12_GO_DEEP_main", request()));

        String content = store.read(WorkerLogStore.OWNER_TASK, "12", 100).get().getContent();
        assertTrue(content.contains("=== engine=GO_DEEP source=poll ==="));
        assertTrue(content.contains("HTTP worker 轮询失败"));
        assertTrue(content.contains("12_GO_DEEP_main"));
    }

    private AnalysisRequest request() {
        return AnalysisRequest.builder()
                .taskId(12L)
                .analysisRunId("12:GO_DEEP:main")
                .build();
    }
}
