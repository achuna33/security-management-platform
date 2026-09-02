package com.codeaudit.verifier.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Callable;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HarnessExecutionServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void recordsSuccessfulHarnessSnapshot() {
        HarnessExecutionService service = service(1000L);

        HarnessExecutionService.HarnessOutcome outcome = service.run("MASKING_PROPERTY_TEST",
                tempDir, new Callable<Map<String, Object>>() {
                    @Override
                    public Map<String, Object> call() {
                        Map<String, Object> output = new LinkedHashMap<String, Object>();
                        output.put("assertion", "ok");
                        return output;
                    }
                });

        assertEquals("PASSED", outcome.getStatus());
        assertEquals("ok", outcome.getOutput().get("assertion"));
        assertTrue(Files.exists(tempDir.resolve(HarnessExecutionService.HARNESS_RESULT_FILE)));
    }

    @Test
    void timesOutLongRunningHarness() {
        HarnessExecutionService service = service(100L);

        HarnessExecutionService.HarnessOutcome outcome = service.run("JWT_ALGORITHM_MUTATION",
                tempDir, new Callable<Map<String, Object>>() {
                    @Override
                    public Map<String, Object> call() throws Exception {
                        Thread.sleep(1000L);
                        return new LinkedHashMap<String, Object>();
                    }
                });

        assertEquals("TIMEOUT", outcome.getStatus());
        assertTrue(Files.exists(tempDir.resolve(HarnessExecutionService.HARNESS_RESULT_FILE)));
    }

    @Test
    void executesWhitelistedProcessCommandWithoutShell() {
        HarnessExecutionService service = service(3000L);
        Path javaBinary = Paths.get(System.getProperty("java.home"), "bin", "java");

        HarnessExecutionService.HarnessOutcome outcome = service.runProcess(
                "PROCESS_SMOKE_TEST", tempDir, Arrays.asList(javaBinary.toString(), "-version"));

        assertEquals("PASSED", outcome.getStatus());
        assertEquals(0, outcome.getOutput().get("exitCode"));
        assertTrue(String.valueOf(outcome.getOutput().get("stdout")).toLowerCase().contains("version"));
    }

    @Test
    void redactsWorkspacePathsFromProcessSnapshotCommand() {
        HarnessExecutionService service = service(3000L);
        Path javaBinary = Paths.get(System.getProperty("java.home"), "bin", "java");
        Path workspaceArg = tempDir.resolve("classes");

        HarnessExecutionService.HarnessOutcome outcome = service.runProcess(
                "PROCESS_COMMAND_REDACTION_TEST", tempDir,
                Arrays.asList(javaBinary.toString(), "-Dprobe.path=" + workspaceArg, "-version"));

        assertEquals("PASSED", outcome.getStatus());
        String command = String.valueOf(outcome.getOutput().get("command"));
        assertFalse(command.contains(tempDir.toAbsolutePath().toString()));
        assertTrue(command.contains("[WORKSPACE]"));
    }

    @Test
    void rejectsExecutableOutsideAllowlist() {
        HarnessExecutionService service = service(1000L);

        HarnessExecutionService.HarnessOutcome outcome = service.runProcess(
                "PROCESS_REJECT_TEST", tempDir, Arrays.asList("/bin/echo", "hello"));

        assertEquals("ERROR", outcome.getStatus());
        assertEquals("process executable is not allowed", outcome.getError());
    }

    private HarnessExecutionService service(long timeoutMs) {
        HarnessExecutionService service = new HarnessExecutionService();
        ReflectionTestUtils.setField(service, "harnessTimeoutMs", timeoutMs);
        ReflectionTestUtils.setField(service, "harnessMaxOutputBytes", 65536);
        ReflectionTestUtils.setField(service, "harnessAllowedExecutables", "java,javac");
        return service;
    }
}
