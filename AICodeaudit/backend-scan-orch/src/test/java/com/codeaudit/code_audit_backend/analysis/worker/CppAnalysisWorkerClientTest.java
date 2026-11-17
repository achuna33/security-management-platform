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
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class CppAnalysisWorkerClientTest {

    @TempDir
    Path tempDir;

    @Test
    void sanitizeRunIdStripsColonFromPlatformIds() {
        assertEquals("183_CPP_SAST_latest",
                CppAnalysisWorkerClient.sanitizeRunId("183:CPP_SAST:latest"));
    }

    // 提交→轮询 COMPLETED→logs→result 全链：facts 信封必须完整回传（引擎 submit 的输入）。
    @Test
    void remoteHappyPathReturnsFactsEnvelope(@TempDir Path project) throws IOException {
        CppWorkerProperties properties = remoteProperties();
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("cpp-worker-logs-test").toString());
        CppAnalysisWorkerClient client = new CppAnalysisWorkerClient(properties, new ObjectMapper(), store);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRemoteRestTemplateForTesting(restTemplate);

        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_CPP_SAST\",\"state\":\"QUEUED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_CPP_SAST\",\"state\":\"RUNNING\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_CPP_SAST\",\"state\":\"COMPLETED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo(
                        "http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST/logs?tail=5000"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("# 引擎=CPP_SAST 来源=worker 状态=COMPLETED", MediaType.TEXT_PLAIN));
        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST/result"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_CPP_SAST\",\"state\":\"COMPLETED\","
                                + "\"engine\":\"CPP_SAST\",\"facts\":{"
                                + "\"schemaVersion\":\"cpp-facts-v1\",\"project\":{\"language\":\"cpp\"},"
                                + "\"findings\":[],\"symbols\":[],\"calls\":[],\"parseErrors\":[]}}}",
                        MediaType.APPLICATION_JSON));

        AnalysisRequest request = AnalysisRequest.builder()
                .taskId(381L).analysisRunId("381:CPP_SAST:latest").build();
        Files.write(project.resolve("main.c"), "int main(void){return 0;}\n".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> envelope = client.analyzeRemote(request, project);
        assertEquals("COMPLETED", String.valueOf(envelope.get("state")));
        assertEquals("CPP_SAST", String.valueOf(envelope.get("engine")));
        @SuppressWarnings("unchecked")
        Map<String, Object> facts = (Map<String, Object>) envelope.get("facts");
        assertEquals("cpp-facts-v1", String.valueOf(facts.get("schemaVersion")));
        server.verify();
    }

    // 回归：提交成功后轮询 GET 失败（worker 崩溃/重启）必须写 poll 分段日志。
    @Test
    void remotePollFailureWritesChannelFailureSegment(@TempDir Path project) throws IOException {
        CppWorkerProperties properties = remoteProperties();
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("cpp-worker-logs-test").toString());
        CppAnalysisWorkerClient client = new CppAnalysisWorkerClient(properties, new ObjectMapper(), store);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRemoteRestTemplateForTesting(restTemplate);

        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_CPP_SAST\",\"state\":\"QUEUED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withServerError());

        AnalysisRequest request = AnalysisRequest.builder()
                .taskId(381L).analysisRunId("381:CPP_SAST:latest").build();
        Files.write(project.resolve("main.c"), "int main(void){return 0;}\n".getBytes(StandardCharsets.UTF_8));
        assertThrows(HttpServerErrorException.class, () -> client.analyzeRemote(request, project));

        String content = store.read(WorkerLogStore.OWNER_TASK, "381", 100).get().getContent();
        assertTrue(content.contains("=== engine=CPP_SAST source=poll ==="));
        assertTrue(content.contains("HTTP worker 轮询失败"));
        assertTrue(content.contains("381_CPP_SAST"));
    }

    // FAILED 终态：result.warnings 首条真实原因必须并入异常文本（对齐 Node 线上事故修复语义）。
    @Test
    void remoteFailedStateExceptionCarriesWarningsDetail(@TempDir Path project) throws IOException {
        CppWorkerProperties properties = remoteProperties();
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("cpp-worker-logs-test").toString());
        CppAnalysisWorkerClient client = new CppAnalysisWorkerClient(properties, new ObjectMapper(), store);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.bindTo(restTemplate).build();
        client.setRemoteRestTemplateForTesting(restTemplate);

        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_CPP_SAST\",\"state\":\"QUEUED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"analysisRunId\":\"381_CPP_SAST\",\"state\":\"FAILED\"}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo(
                        "http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST/logs?tail=5000"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("# worker 日志", MediaType.TEXT_PLAIN));
        server.expect(requestTo("http://cpp-analysis-worker:18091/worker/v1/analysis-runs/381_CPP_SAST/result"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess(
                        "{\"state\":\"FAILED\",\"warnings\":[{\"message\":\"artifactPath 不存在: /app/uploads/missing.zip\"}]}",
                        MediaType.APPLICATION_JSON));

        AnalysisRequest request = AnalysisRequest.builder()
                .taskId(381L).analysisRunId("381:CPP_SAST:latest").build();
        Files.write(project.resolve("main.c"), "int main(void){return 0;}\n".getBytes(StandardCharsets.UTF_8));
        IOException error = assertThrows(IOException.class, () -> client.analyzeRemote(request, project));
        assertTrue(error.getMessage().contains("CPP worker FAILED"));
        assertTrue(error.getMessage().contains("artifactPath 不存在"),
                "worker 侧真实失败原因必须并入异常: " + error.getMessage());
    }

    // CLI spawn 失败（command 不存在）：channel-failure 日志必须落盘留痕。
    @Test
    void cliSpawnFailureStillWritesChannelFailureLog(@TempDir Path project) throws IOException {
        CppWorkerProperties properties = new CppWorkerProperties();
        properties.setEnabled(true);
        properties.setCommand("/nonexistent/cpp-worker-python");
        Path script = tempDir.resolve("cpp-analyze");
        Files.write(script, "#!/usr/bin/env python3\n".getBytes(StandardCharsets.UTF_8));
        properties.setScriptPath(script.toString());
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("cpp-worker-logs-test").toString());
        CppAnalysisWorkerClient client = new CppAnalysisWorkerClient(properties, new ObjectMapper(), store);
        AnalysisRequest request = AnalysisRequest.builder().taskId(381L).build();
        try {
            client.analyze(project, request);
            fail("spawn 失败应抛 IOException");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().contains("Cannot run program"));
        }
        String content = store.read(WorkerLogStore.OWNER_TASK, "381", 100).get().getContent();
        assertTrue(content.contains("=== engine=CPP_SAST source=spawn ==="));
        assertTrue(content.contains("CLI worker 进程启动失败"));
        assertTrue(content.contains("Cannot run program"), "spawn 失败根因必须落盘");
    }

    // 脚本必须真实存在（docker 部署下默认 script-path 指向容器外路径，死通道不得判可用）。
    @Test
    void localAvailableRequiresExistingScriptFile() throws IOException {
        CppWorkerProperties cpp = new CppWorkerProperties();
        cpp.setEnabled(true);
        cpp.setCommand("python3");
        cpp.setScriptPath(tempDir.resolve("cpp-analyze").toString());

        assertFalse(cpp.localAvailable(), "脚本不存在不得判定 CLI 可用");

        Files.write(tempDir.resolve("cpp-analyze"), "#!/usr/bin/env python3\n".getBytes(StandardCharsets.UTF_8));
        assertTrue(cpp.localAvailable());
    }

    private CppWorkerProperties remoteProperties() {
        CppWorkerProperties properties = new CppWorkerProperties();
        properties.setEnabled(true);
        properties.setHttpEnabled(true);
        properties.setHttpBaseUrl("http://cpp-analysis-worker:18091/");
        properties.setHttpPollIntervalMillis(1);
        return properties;
    }
}
