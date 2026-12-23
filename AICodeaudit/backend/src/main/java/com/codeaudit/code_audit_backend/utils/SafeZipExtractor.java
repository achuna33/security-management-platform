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
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

/**
 * zip-slip 防护解压：条目路径规范化后必须落在目标目录内，拒绝绝对路径与 ../ 穿越。
 * 另有解压膨胀防线：条目数与解压总量上限（默认对齐源码包口径 20 万条 / 2048MB），
 * 拦截压缩比异常的 zip bomb；上限可用 {@link #extract(Path, Path, int, long)} 按调用方场景收紧。
 */
public final class SafeZipExtractor {

    private static final int BUFFER_SIZE = 64 * 1024;
    /** 默认条目数上限（对齐 ai.audit.code-store-max-entries 源码条目口径）。 */
    private static final int DEFAULT_MAX_ENTRIES = 200000;
    /** 默认解压总量上限（对齐 git-source.package.max-source-size-mb=2048 源码包口径）。 */
    private static final long DEFAULT_MAX_TOTAL_BYTES = 2048L * 1024L * 1024L;

    private SafeZipExtractor() {
    }

    public static void extract(Path zipPath, Path targetDir) throws IOException {
        extract(zipPath, targetDir, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_TOTAL_BYTES);
    }

    public static void extract(Path zipPath, Path targetDir, int maxEntries, long maxTotalBytes)
            throws IOException {
        Files.createDirectories(targetDir);
        Path normalizedTarget = targetDir.toAbsolutePath().normalize();
        long totalBytes = 0L;
        int entryCount = 0;
        try (ZipInputStream input = new ZipInputStream(Files.newInputStream(zipPath), ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                if (++entryCount > maxEntries) {
                    throw new IOException("zip 条目数超过上限（" + maxEntries + "），已拒绝解压");
                }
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
                    totalBytes = copy(input, output, totalBytes, maxTotalBytes);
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

    private static long copy(InputStream input, OutputStream output, long totalBytes, long maxTotalBytes)
            throws IOException {
        byte[] buffer = new byte[BUFFER_SIZE];
        int read;
        long total = totalBytes;
        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > maxTotalBytes) {
                throw new IOException("zip 解压总量超过上限（" + (maxTotalBytes / 1024L / 1024L)
                        + "MB），已拒绝解压");
            }
            output.write(buffer, 0, read);
        }
        return total;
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
