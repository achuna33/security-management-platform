package com.codeaudit.code_audit_backend.audit.codeql;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CodeQlRunnerConfigTest {

    @Test
    void rejectsBlankAndUnknownMode() {
        IllegalArgumentException blank = assertThrows(IllegalArgumentException.class,
                () -> CodeQlRunnerConfig.validateMode(" "));
        assertTrueMessage(blank, "CODEQL_CONFIG_INVALID");
        IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class,
                () -> CodeQlRunnerConfig.validateMode("k8s"));
        assertTrueMessage(unknown, "仅允许 docker 或 local");
    }

    @Test
    void acceptsDockerAndLocal() {
        assertEquals("docker", CodeQlRunnerConfig.validateMode("Docker"));
        assertEquals("local", CodeQlRunnerConfig.validateMode("LOCAL"));
    }

    @Test
    void localModeRequiresExistingCli(@TempDir Path dir) throws Exception {
        assertThrows(IllegalArgumentException.class,
                () -> CodeQlRunnerConfig.validateLocalCli("local", ""));
        assertThrows(IllegalArgumentException.class,
                () -> CodeQlRunnerConfig.validateLocalCli("local", dir.resolve("missing").toString()));
        Path cli = dir.resolve("codeql");
        Files.write(cli, new byte[] { 0 });
        CodeQlRunnerConfig.validateLocalCli("local", cli.toString());
        CodeQlRunnerConfig.validateLocalCli("docker", "/no/such/cli");
    }

    private static void assertTrueMessage(IllegalArgumentException error, String fragment) {
        org.junit.jupiter.api.Assertions.assertTrue(
                error.getMessage() != null && error.getMessage().contains(fragment),
                error.getMessage());
    }
}
