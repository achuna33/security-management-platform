package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
}
