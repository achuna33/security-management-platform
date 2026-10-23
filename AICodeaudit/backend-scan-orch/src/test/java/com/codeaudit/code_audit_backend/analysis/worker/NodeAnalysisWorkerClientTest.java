package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class NodeAnalysisWorkerClientTest {

    @TempDir
    Path tempDir;

    @Test
    void sanitizeRunIdStripsColonFromPlatformIds() {
        assertEquals("183_NODE_SAST_latest",
                NodeAnalysisWorkerClient.sanitizeRunId("183:NODE_SAST:latest"));
    }

    @Test
    void cliSpawnFailureStillWritesChannelFailureLog(@TempDir Path project) {
        NodeWorkerProperties properties = new NodeWorkerProperties();
        properties.setEnabled(true);
        properties.setCommand("/nonexistent/node-worker-bin");
        properties.setScriptPath("/nonexistent/worker.js");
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
}
