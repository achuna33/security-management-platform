package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArtifactManifestServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void directoryManifestRejectsOversizedRecognizedEntry() throws Exception {
        Path sourceDir = Files.createDirectories(tempDir.resolve("src/main/java/com/example"));
        Files.write(sourceDir.resolve("Huge.java"), new byte[16]);
        ArtifactManifestService service = new ArtifactManifestService(new CallGraphRuntimeConfig(1, "full"));

        IOException error = assertThrows(
                IOException.class,
                () -> service.buildManifest(tempDir, Collections.<String>emptyList(), 8L));

        assertTrue(error.getMessage().contains("manifest entry exceeds max size"));
    }

    @Test
    void directoryManifestKeepsNormalRecognizedEntries() throws Exception {
        Path sourceDir = Files.createDirectories(tempDir.resolve("src/main/java/com/example"));
        Files.write(sourceDir.resolve("App.java"), "class App {}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        ArtifactManifestService service = new ArtifactManifestService(new CallGraphRuntimeConfig(1, "full"));

        Map<String, String> manifest = service.buildManifest(tempDir, Collections.<String>emptyList(), 1024L);

        assertEquals(1, manifest.size());
        assertTrue(manifest.containsKey("src/main/java/com/example/App.java"));
    }

    @Test
    void directoryManifestRejectsManyRecognizedEntriesOverTotalBudget() throws Exception {
        Path sourceDir = Files.createDirectories(tempDir.resolve("src/main/java/com/example"));
        Files.write(sourceDir.resolve("One.java"), new byte[6]);
        Files.write(sourceDir.resolve("Two.java"), new byte[6]);
        ArtifactManifestService service = new ArtifactManifestService(new CallGraphRuntimeConfig(1, "full"));

        IOException error = assertThrows(
                IOException.class,
                () -> service.buildManifest(tempDir, Collections.<String>emptyList(), 8L, 10L));

        assertTrue(error.getMessage().contains("total max size"));
    }
}
