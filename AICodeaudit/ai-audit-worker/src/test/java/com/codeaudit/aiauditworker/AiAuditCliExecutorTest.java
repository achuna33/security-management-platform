package com.codeaudit.aiauditworker;

import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import com.codeaudit.aiauditworker.service.AiAuditCliExecutor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 方案 S4-4a：CLI 参数模板渲染（含空格路径）+ 注入面校验 + echo 端到端。 */
class AiAuditCliExecutorTest {

    @TempDir
    Path tempDir;

    @Test
    void buildCommandResolvesPlaceholdersAndKeepsSpacePaths() throws Exception {
        AiAuditCliExecutor executor = new AiAuditCliExecutor(30, 60);
        Path artifact = Paths.get(tempDir.toString(), "my project dir");
        AiAuditRunRequest request = request("/bin/echo", artifact,
                Arrays.asList("--project", "{project}", "--target", "{target}"));

        List<String> argv = executor.buildCommand(request,
                Paths.get(tempDir.toString(), "out.json"), null);

        assertEquals("/bin/echo", argv.get(0));
        assertEquals("--project", argv.get(1));
        assertEquals("7", argv.get(2));
        assertEquals(artifact.toAbsolutePath().toString(), argv.get(4));
        assertEquals(5, argv.size());
    }

    @Test
    void shellMetacharactersInCommandAreRejected() {
        AiAuditCliExecutor executor = new AiAuditCliExecutor(30, 60);
        AiAuditRunRequest request = request("/bin/sh -c", tempDir, Arrays.asList("x"));
        assertThrows(IllegalArgumentException.class, () ->
                executor.buildCommand(request, Paths.get(tempDir.toString(), "o.json"), null));
    }

    @Test
    void echoExecutableCompletesWithExitZero() {
        AiAuditCliExecutor executor = new AiAuditCliExecutor(30, 60);
        AiAuditRunResult result = executor.execute(request("/bin/echo", tempDir,
                Arrays.asList("hello")));
        assertEquals("COMPLETED", result.state());
        assertEquals(Integer.valueOf(0), result.exitCode());
        assertEquals(AiAuditRunResult.ANALYZER_VERSION, result.analyzerVersion());
    }

    @Test
    void failingExecutableReportsFailureWithStdout() {
        AiAuditCliExecutor executor = new AiAuditCliExecutor(30, 60);
        AiAuditRunRequest request = new AiAuditRunRequest("run-fail", 7L, tempDir.toString(),
                "/usr/bin/false", Arrays.asList("x"), null, 30);
        AiAuditRunResult result = executor.execute(request);
        assertEquals("FAILED", result.state());
        assertTrue(result.exitCode() != 0);
    }

    private AiAuditRunRequest request(String command, Path artifact, List<String> args) {
        return new AiAuditRunRequest("run-test", 7L, artifact.toAbsolutePath().toString(),
                command, args, "# playbook", 30);
    }
}
