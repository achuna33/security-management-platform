package com.codeaudit.code_audit_backend.utils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 解析应用日志目录，与 logback 文件 appender 使用同一规则。
 * 兼容：从 {@code backend/} 启动、从仓库/安装包根目录启动、Docker {@code /app} 布局。
 */
public final class LogDirectoryResolver {

    private LogDirectoryResolver() {
    }

    /**
     * 将配置中的日志目录（可为相对路径）解析为绝对路径。
     *
     * @param configured 例如 {@code logs} 或 {@code /app/logs}
     */
    public static Path resolve(String configured) {
        String raw = configured == null ? "logs" : configured.trim();
        if (raw.isEmpty()) {
            raw = "logs";
        }
        while (raw.endsWith("/") || raw.endsWith("\\")) {
            raw = raw.substring(0, raw.length() - 1);
        }

        Path p = Paths.get(raw);
        if (p.isAbsolute()) {
            return p.normalize();
        }

        Path base = resolveLogBaseDir();
        return base.resolve(p).normalize();
    }

    /**
     * 相对 {@code logs} 子目录应挂载的基准目录（通常为 {@code backend/} 或 {@code user.dir}）。
     */
    public static Path resolveLogBaseDir() {
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        String cwdName = cwd.getFileName() != null ? cwd.getFileName().toString() : "";
        if ("backend".equals(cwdName)) {
            return cwd;
        }

        Path repoRoot = RepoRootResolver.resolveRepoRoot();
        Path backendDir = repoRoot.resolve("backend");
        if (Files.isDirectory(backendDir)) {
            if (Files.isRegularFile(backendDir.resolve("code-audit-backend.jar"))) {
                return backendDir;
            }
            if (Files.isDirectory(backendDir.resolve("src"))) {
                return backendDir;
            }
        }
        return cwd;
    }
}
