package com.codeaudit.verifier.analysis;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceReaderTest {

    @TempDir
    Path tempDir;

    @Test
    void rejectsArtifactAboveConfiguredLimit() throws Exception {
        Path artifact = tempDir.resolve("artifact.zip");
        Files.write(artifact, "0123456789".getBytes(StandardCharsets.UTF_8));

        SourceReader reader = reader(64, 5);

        assertTrue(reader.read(artifact).isEmpty());
    }

    @Test
    void capsTotalSourceBytesAcrossDirectory() throws Exception {
        Path first = tempDir.resolve("First.java");
        Path second = tempDir.resolve("Second.java");
        Files.write(first, "12345".getBytes(StandardCharsets.UTF_8));
        Files.write(second, "67890".getBytes(StandardCharsets.UTF_8));

        SourceReader reader = reader(64, 1024);
        ReflectionTestUtils.setField(reader, "maxTotalSourceBytes", 5L);

        List<SourceReader.SourceFile> sources = reader.read(tempDir);

        assertEquals(1, sources.size());
        assertTrue("First.java".equals(sources.get(0).getPath())
                || "Second.java".equals(sources.get(0).getPath()));
    }

    @Test
    void rejectsArtifactOutsideAllowedRoot() throws Exception {
        Path artifact = tempDir.resolve("Artifact.java");
        Files.write(artifact, "class Artifact {}".getBytes(StandardCharsets.UTF_8));
        Path otherRoot = Files.createTempDirectory("security-agent-allowed-root-");

        SourceReader reader = reader(64, 1024);
        ReflectionTestUtils.setField(reader, "allowedArtifactRoots", otherRoot.toString());

        assertThrows(SecurityException.class, () -> reader.read(artifact));
    }

    private SourceReader reader(long totalBytes, long artifactBytes) {
        SourceReader reader = new SourceReader();
        ReflectionTestUtils.setField(reader, "maxSourceFiles", 100);
        ReflectionTestUtils.setField(reader, "maxSourceFileBytes", 1024L);
        ReflectionTestUtils.setField(reader, "maxTotalSourceBytes", totalBytes);
        ReflectionTestUtils.setField(reader, "maxArtifactBytes", artifactBytes);
        return reader;
    }
}
