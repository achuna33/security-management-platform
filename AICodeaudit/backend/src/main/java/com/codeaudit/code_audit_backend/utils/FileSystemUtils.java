package com.codeaudit.code_audit_backend.utils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 落地文件删除工具（Java 8 兼容）。
 */
public final class FileSystemUtils {

    private static final Logger log = LoggerFactory.getLogger(FileSystemUtils.class);

    private FileSystemUtils() {
    }

    /**
     * 确保目录存在；不存在则递归创建。
     */
    public static void ensureDirectoryExists(Path dir) {
        if (dir == null) {
            return;
        }
        try {
            if (!Files.exists(dir)) {
                Files.createDirectories(dir);
                log.info("已创建目录: {}", dir.toAbsolutePath());
            }
        } catch (IOException e) {
            log.warn("创建目录失败: {}", dir, e);
        }
    }

    /**
     * 递归删除文件或目录；路径不存在时静默返回。
     */
    public static void deleteRecursively(Path path) {
        if (path == null) {
            return;
        }
        try {
            if (Files.notExists(path)) {
                return;
            }
            if (Files.isDirectory(path)) {
                Files.walk(path)
                        .sorted((a, b) -> b.getNameCount() - a.getNameCount())
                        .forEach(p -> {
                            try {
                                Files.deleteIfExists(p);
                            } catch (IOException e) {
                                log.warn("删除路径失败: {}", p, e);
                            }
                        });
            } else {
                Files.deleteIfExists(path);
            }
        } catch (IOException e) {
            log.warn("删除落地文件失败: {}", path, e);
        }
    }
}
