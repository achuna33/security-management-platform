package com.codeaudit.code_audit_backend.utils;

import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * zip-slip 防护解压：条目路径规范化后必须落在目标目录内，拒绝绝对路径与 ../ 穿越。
 */
public final class SafeZipExtractor {

    private static final int BUFFER_SIZE = 64 * 1024;

    private SafeZipExtractor() {
    }

    public static void extract(Path zipPath, Path targetDir) throws IOException {
        Files.createDirectories(targetDir);
        Path normalizedTarget = targetDir.toAbsolutePath().normalize();
        try (ZipInputStream input = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                Path resolved = resolveEntry(normalizedTarget, entry.getName());
                if (resolved == null) {
                    continue;
                }
                if (entry.isDirectory()) {
                    Files.createDirectories(resolved);
                    continue;
                }
                Path parent = resolved.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                try (OutputStream output = Files.newOutputStream(resolved)) {
                    copy(input, output);
                }
            }
        }
    }

    private static Path resolveEntry(Path targetDir, String entryName) throws IOException {
        if (!StringUtils.hasText(entryName)) {
            return null;
        }
        String normalized = entryName.replace('\\', '/');
        Path resolved = Paths.get(targetDir.toString(), normalized).toAbsolutePath().normalize();
        if (!resolved.startsWith(targetDir)) {
            throw new IOException("zip 条目路径越界（zip-slip），已拒绝: " + entryName);
        }
        return resolved;
    }

    private static void copy(InputStream input, OutputStream output) throws IOException {
        byte[] buffer = new byte[BUFFER_SIZE];
        int read;
        while ((read = input.read(buffer)) != -1) {
            output.write(buffer, 0, read);
        }
    }

    /** 静默删除目录树（清理临时工作区用）。 */
    public static void deleteRecursively(Path path) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try {
            Files.walk(path)
                    .sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }
}
