package com.codeaudit.code_audit_backend.utils.archive;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Stream;

public class ArchiveReadHandle implements AutoCloseable {
    private final Path originalPath;
    private final Path effectivePath;
    private final ArchiveFormat originalFormat;
    private final ArchiveFormat effectiveFormat;
    private final Path tempRoot;

    public ArchiveReadHandle(Path originalPath,
                             Path effectivePath,
                             ArchiveFormat originalFormat,
                             ArchiveFormat effectiveFormat,
                             Path tempRoot) {
        this.originalPath = originalPath;
        this.effectivePath = effectivePath;
        this.originalFormat = originalFormat;
        this.effectiveFormat = effectiveFormat;
        this.tempRoot = tempRoot;
    }

    public Path getOriginalPath() {
        return originalPath;
    }

    public Path getEffectivePath() {
        return effectivePath;
    }

    public ArchiveFormat getOriginalFormat() {
        return originalFormat;
    }

    public ArchiveFormat getEffectiveFormat() {
        return effectiveFormat;
    }

    public boolean hasTempResources() {
        return tempRoot != null;
    }

    @Override
    public void close() throws IOException {
        if (tempRoot == null || !Files.exists(tempRoot)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(tempRoot)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (Exception ignored) {
                }
            });
        }
    }
}
