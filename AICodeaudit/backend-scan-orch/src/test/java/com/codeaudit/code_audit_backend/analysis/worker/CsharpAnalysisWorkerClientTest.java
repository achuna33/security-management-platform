package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpMethod;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.HttpServerErrorException;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;

class CsharpAnalysisWorkerClientTest {

    @TempDir
    Path tempDir;

    @Test
    void sanitizeRunIdReplacesColon() {
        assertEquals("42_CSHARP_SAST_main", CsharpAnalysisWorkerClient.sanitizeRunId("42:CSHARP_SAST:main"));
    }

    @Test
    void csprojScriptPathInsertsDotnetRun() {
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        properties.setCommand("dotnet");
        properties.setScriptPath("/opt/worker/CsharpAnalysisWorker.csproj");
        CsharpAnalysisWorkerClient client = new CsharpAnalysisWorkerClient(properties, new ObjectMapper(),
                WorkerLogStore.forDirectory(tempDir.resolve("csharp-worker-logs-test").toString()));
        List<String> command = client.buildCliCommand(tempDir, tempDir.resolve("out.json"), null);
        // CsharpDotnetLocator 会把 "dotnet" 解析为本机绝对路径（如 ~/.dotnet/dotnet），断言须环境无关
        assertTrue(command.get(0).endsWith("dotnet"));
        assertEquals("run", command.get(1));
        assertEquals("--project", command.get(2));
        assertTrue(command.contains("analyze"));
        assertTrue(command.contains("--"));
    }

    @Test
    void dllScriptPathDoesNotInsertRunProject() {
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        properties.setCommand("dotnet");
        properties.setScriptPath("/opt/worker/CsharpAnalysisWorker.dll");
        CsharpAnalysisWorkerClient client = new CsharpAnalysisWorkerClient(properties, new ObjectMapper(),
                WorkerLogStore.forDirectory(tempDir.resolve("csharp-worker-logs-test").toString()));
        List<String> command = client.buildCliCommand(tempDir, tempDir.resolve("out.json"), null);
        assertEquals("/opt/worker/CsharpAnalysisWorker.dll", command.get(1));
        assertEquals("analyze", command.get(2));
    }

    @Test
    void cliCommandIncludesRuleCodes() {
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        properties.setCommand("dotnet");
        properties.setScriptPath("/opt/worker/CsharpAnalysisWorker.dll");
        CsharpAnalysisWorkerClient client = new CsharpAnalysisWorkerClient(properties, new ObjectMapper(),
                WorkerLogStore.forDirectory(tempDir.resolve("csharp-worker-logs-test").toString()));
        AnalysisRequest request = AnalysisRequest.builder()
                .ruleCodes(Collections.singletonList("csharp-xss"))
                .build();
        List<String> command = client.buildCliCommand(tempDir, tempDir.resolve("out.json"), request);
        assertTrue(command.contains("--rule-codes"));
        assertTrue(command.contains("csharp-xss"));
    }

    @Test
    void cliSpawnFailureStillWritesChannelFailureLog(@TempDir Path project) throws java.io.IOException {
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        properties.setEnabled(true);
        properties.setCommand("/nonexistent/csharp-worker-bin");
        // 脚本必须真实存在（localAvailable 校验），失败点保留在不存在的 command 上
        Path script = tempDir.resolve("CsharpAnalysisWorker.dll");
        java.nio.file.Files.write(script, new byte[] { 1 });
        properties.setScriptPath(script.toString());
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("csharp-worker-logs-test").toString());
        CsharpAnalysisWorkerClient client = new CsharpAnalysisWorkerClient(properties, new ObjectMapper(), store);
        AnalysisRequest request = AnalysisRequest.builder().taskId(380L).build();
        try {
            client.analyze(project, request);
            fail("spawn 失败应抛 IOException");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().contains("Cannot run program"));
        }
        String content = store.read(WorkerLogStore.OWNER_TASK, "380", 100).get().getContent();
        assertTrue(content.contains("=== engine=CSHARP_SAST source=spawn ==="));
        assertTrue(content.contains("CLI worker 进程启动失败"));
        assertTrue(content.contains("Cannot run program"), "spawn 失败根因必须落盘（任务 #380 场景）");
    }

    @Test
    void httpSubmitFailureWritesChannelFailureLog(@TempDir Path artifact) {
        CsharpWorkerProperties properties = new CsharpWorkerProperties();
        properties.setHttpEnabled(true);
        properties.setHttpBaseUrl("http://csharp-analysis-worker:18088/");
        WorkerLogStore store = WorkerLogStore.forDirectory(
                tempDir.resolve("csharp-worker-logs-test").toString());
        CsharpAnalysisWorkerClient client = new CsharpAnalysisWorkerClient(properties, new ObjectMapper(), store);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer.bindTo(restTemplate).build()
                .expect(requestTo("http://csharp-analysis-worker:18088/worker/v1/analysis-runs"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withServerError());
        client.setRemoteRestTemplateForTesting(restTemplate);

        AnalysisRequest request = AnalysisRequest.builder()
                .taskId(380L)
                .analysisRunId("380:CSHARP_SAST:main")
                .build();
        // 提交失败无 runId 可拉日志，但失败本身必须落盘
        assertThrows(HttpServerErrorException.class, () -> client.analyzeRemote(request, artifact));

        String content = store.read(WorkerLogStore.OWNER_TASK, "380", 100).get().getContent();
        assertTrue(content.contains("=== engine=CSHARP_SAST source=submit ==="));
        assertTrue(content.contains("HTTP worker 提交失败"));
        assertTrue(content.contains("csharp-analysis-worker:18088"));
    }
}
