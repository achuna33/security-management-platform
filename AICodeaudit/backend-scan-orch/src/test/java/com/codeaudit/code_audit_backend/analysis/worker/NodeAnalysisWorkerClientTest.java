package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.HttpServerErrorException;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class NodeAnalysisWorkerClientTest {

    @TempDir
    Path tempDir;

    @Test
    void sanitizeRunIdStripsColonFromPlatformIds() {
        assertEquals("183_NODE_SAST_latest",
                NodeAnalysisWorkerClient.sanitizeRunId("183:NODE_SAST:latest"));
    }

    @Test
    void cliSpawnFailureStillWritesChannelFailureLog(@TempDir Path project) throws IOException {
        NodeWorkerProperties properties = new NodeWorkerProperties();
        properties.setEnabled(true);
        properties.setCommand("/nonexistent/node-worker-bin");
        // 脚本必须真实存在（localAvailable 校验），失败点保留在不存在的 command 上
        Path script = tempDir.resolve("worker.js");
        Files.write(script, "console.log('noop');\n".getBytes(StandardCharsets.UTF_8));
        properties.setScriptPath(script.toString());
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("node-worker-logs-test").toString());
        NodeAnalysisWorkerClient client = new NodeAnalysisWorkerClient(properties, new ObjectMapper(), store);
        AnalysisRequest request = AnalysisRequest.builder().taskId(381L).build();
        try {
            client.analyze(project, request);
            fail("spawn 失败应抛 IOException");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().contains("Cannot run program"));
        }
        String content = store.read(WorkerLogStore.OWNER_TASK, "381", 100).get().getContent();
        assertTrue(content.contains("=== engine=NODE_SAST source=spawn ==="));
        assertTrue(content.contains("CLI worker 进程启动失败"));
        assertTrue(content.contains("Cannot run program"), "spawn 失败根因必须落盘");
    }

    // 回归：提交成功后轮询 GET 失败（worker 崩溃/重启）必须写 poll 分段，
    // 不再让任务日志抽屉只剩空态。
    @Test
    void remotePollFailureWritesChannelFailureSegment(@TempDir Path project) throws IOException {
        NodeWorkerProperties properties = remoteProperties();
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("node-worker-logs-test").toString());
        NodeAnalysisWorkerClient client = new NodeAnalysisWorkerClient(properties, new ObjectMapper(), store);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRemoteRestTemplateForTesting(restTemplate);

        server.expect(requestTo("http://node-analysis-worker:18089/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_NODE_SAST\",\"state\":\"QUEUED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://node-analysis-worker:18089/worker/v1/analysis-runs/381_NODE_SAST"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withServerError());

        AnalysisRequest request = AnalysisRequest.builder()
                .taskId(381L).analysisRunId("381:NODE_SAST:latest").build();
        Files.write(project.resolve("probe.js"), "var x = 1;\n".getBytes(StandardCharsets.UTF_8));
        assertThrows(HttpServerErrorException.class, () -> client.analyzeRemote(request, project));

        String content = store.read(WorkerLogStore.OWNER_TASK, "381", 100).get().getContent();
        assertTrue(content.contains("=== engine=NODE_SAST source=poll ==="));
        assertTrue(content.contains("HTTP worker 轮询失败"));
        assertTrue(content.contains("381_NODE_SAST"));
    }

    // 回归（线上 task-415/424 事故）：FAILED 终态异常只写 "NODE worker FAILED"，
    // worker 侧真实原因（result.warnings）被丢弃；现必须并入异常文本直达调度日志。
    @Test
    void remoteFailedStateExceptionCarriesWarningsDetail(@TempDir Path project) throws IOException {
        NodeWorkerProperties properties = remoteProperties();
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("node-worker-logs-test").toString());
        NodeAnalysisWorkerClient client = new NodeAnalysisWorkerClient(properties, new ObjectMapper(), store);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRemoteRestTemplateForTesting(restTemplate);

        server.expect(requestTo("http://node-analysis-worker:18089/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_NODE_SAST\",\"state\":\"QUEUED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://node-analysis-worker:18089/worker/v1/analysis-runs/381_NODE_SAST"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_NODE_SAST\",\"state\":\"FAILED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo(
                        "http://node-analysis-worker:18089/worker/v1/analysis-runs/381_NODE_SAST/logs?tail=5000"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("# worker 日志", MediaType.TEXT_PLAIN));
        server.expect(requestTo("http://node-analysis-worker:18089/worker/v1/analysis-runs/381_NODE_SAST/result"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess(
                        "{\"state\":\"FAILED\",\"warnings\":[{\"message\":\"ENOENT: no such file or directory, scandir '/app/uploads/missing'\"}]}",
                        MediaType.APPLICATION_JSON));

        AnalysisRequest request = AnalysisRequest.builder()
                .taskId(381L).analysisRunId("381:NODE_SAST:latest").build();
        Files.write(project.resolve("probe.js"), "var x = 1;\n".getBytes(StandardCharsets.UTF_8));
        IOException error = assertThrows(IOException.class, () -> client.analyzeRemote(request, project));
        assertTrue(error.getMessage().contains("NODE worker FAILED"));
        assertTrue(error.getMessage().contains("ENOENT: no such file or directory"),
                "worker 侧真实失败原因必须并入异常: " + error.getMessage());
    }

    // 回归：docker 部署下默认 script-path 指向容器外路径，仅凭配置非空曾把死通道
    // 判为可用 CLI 兜底（每次回落必失败 Cannot find module）。脚本必须真实存在。
    @Test
    void localAvailableRequiresExistingScriptFile() throws IOException {
        NodeWorkerProperties node = new NodeWorkerProperties();
        node.setEnabled(true);
        node.setCommand("node");
        node.setScriptPath(tempDir.resolve("node-analyze").toString());
        PhpWorkerProperties php = new PhpWorkerProperties();
        php.setEnabled(true);
        php.setCommand("php");
        php.setScriptPath(tempDir.resolve("php-analyze").toString());
        CsharpWorkerProperties csharp = new CsharpWorkerProperties();
        csharp.setEnabled(true);
        csharp.setCommand("dotnet");
        csharp.setScriptPath(tempDir.resolve("CsharpWorker.csproj").toString());

        assertFalse(node.localAvailable(), "脚本不存在不得判定 CLI 可用");
        assertFalse(php.localAvailable());
        assertFalse(csharp.localAvailable());

        Files.write(tempDir.resolve("node-analyze"), "#!/bin/sh\n".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("php-analyze"), "#!/bin/sh\n".getBytes(StandardCharsets.UTF_8));
        Files.write(tempDir.resolve("CsharpWorker.csproj"), "<Project/>\n".getBytes(StandardCharsets.UTF_8));
        assertTrue(node.localAvailable());
        assertTrue(php.localAvailable());
        assertTrue(csharp.localAvailable());
    }

    private NodeWorkerProperties remoteProperties() {
        NodeWorkerProperties properties = new NodeWorkerProperties();
        properties.setEnabled(true);
        properties.setHttpEnabled(true);
        properties.setHttpBaseUrl("http://node-analysis-worker:18089/");
        properties.setHttpPollIntervalMillis(1);
        return properties;
    }
}
