package com.codeaudit.code_audit_backend.utils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 解析仓库根目录（兼容从 {@code backend/} 或仓库根目录启动 JVM）。
 */
public final class RepoRootResolver {

    private RepoRootResolver() {
    }

    public static Path resolveRepoRoot() {
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        String name = cwd.getFileName() != null ? cwd.getFileName().toString() : "";
        if ("backend".equals(name)) {
            Path parent = cwd.getParent();
            return parent != null ? parent : cwd;
        }
        if (Files.isDirectory(cwd.resolve("backend"))) {
            return cwd;
        }
        if (cwd.getParent() != null && Files.isDirectory(cwd.getParent().resolve("backend"))) {
            return cwd.getParent();
        }
        return cwd;
    }
}
