package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

class TaskArtifactBinderTest {

    @Test
    void missingSnapshotPathDoesNotFallBackToProjectCurrentFile(@TempDir Path tempDir) throws Exception {
        Path snapshot = tempDir.resolve("task-snapshot.zip");
        Path current = Files.createFile(tempDir.resolve("project-current.zip"));
        AtomicBoolean fallbackUsed = new AtomicBoolean(false);

        Path resolved = TaskArtifactBinder.resolve(snapshot.toString(), "project-current.zip",
                new TaskArtifactBinder.FilenameResolver() {
                    @Override
                    public Path resolve(String filename) {
                        fallbackUsed.set(true);
                        return current;
                    }
                });

        assertNull(resolved);
        assertFalse(fallbackUsed.get());
    }

    @Test
    void presentSnapshotPathIsUsed(@TempDir Path tempDir) throws Exception {
        Path snapshot = Files.createFile(tempDir.resolve("task-snapshot.zip"));
        Path resolved = TaskArtifactBinder.resolve(snapshot.toString(), "ignored.zip",
                new TaskArtifactBinder.FilenameResolver() {
                    @Override
                    public Path resolve(String filename) {
                        throw new AssertionError("must not fall back");
                    }
                });
        assertEquals(snapshot.toAbsolutePath().normalize(), resolved.toAbsolutePath().normalize());
    }
}
