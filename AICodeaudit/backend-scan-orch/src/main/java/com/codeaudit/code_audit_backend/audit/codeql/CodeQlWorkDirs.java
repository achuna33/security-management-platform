package com.codeaudit.code_audit_backend.audit.codeql;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * CodeQL 扫描工作目录（CQL-1）：创建与可靠删除，避免 Files.walk 未关闭导致残留。
 */
public final class CodeQlWorkDirs {

    static final String PREFIX = "codeql-work-";

    private CodeQlWorkDirs() {
    }

    public static Path create() throws IOException {
        return Files.createTempDirectory(PREFIX);
    }

    public static boolean deleteQuietly(Path workDir) {
        if (workDir == null || !Files.exists(workDir)) {
            return true;
        }
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                deleteTree(workDir);
                if (!Files.exists(workDir)) {
                    return true;
                }
            } catch (IOException ignored) {
                /* retry */
            }
            try {
                Thread.sleep(40L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        if (Files.exists(workDir)) {
            workDir.toFile().deleteOnExit();
            return false;
        }
        return true;
    }

    static void deleteTree(Path root) throws IOException {
        List<Path> paths;
        Stream<Path> walk = Files.walk(root);
        try {
            paths = walk.sorted(Comparator.reverseOrder()).collect(Collectors.toList());
        } finally {
            walk.close();
        }
        List<IOException> errors = new ArrayList<IOException>();
        for (Path path : paths) {
            try {
                Files.deleteIfExists(path);
            } catch (IOException error) {
                errors.add(error);
            }
        }
        if (!errors.isEmpty() && Files.exists(root)) {
            throw errors.get(0);
        }
    }
}
