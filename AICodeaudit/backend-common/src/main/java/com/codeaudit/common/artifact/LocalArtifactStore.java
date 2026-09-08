package com.codeaudit.common.artifact;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

/**
 * 本地文件系统实现（微服务改造 M0）：baseDir 即现有 {@code uploadFilePath}
 * （默认 {@code ${user.dir}/uploads/}），key 布局与现状完全一致，读路径零变化。
 *
 * <p>安全约束：key 必须解析为 baseDir 内的相对路径，拒绝路径穿越与绝对路径
 * （上传文件名是不可信输入）。
 */
public class LocalArtifactStore implements ArtifactStore {

    private final Path baseDir;

    public LocalArtifactStore(Path baseDir) {
        Path normalized = baseDir == null ? null : baseDir.toAbsolutePath().normalize();
        if (normalized == null) {
            throw new IllegalArgumentException("baseDir must not be null");
        }
        this.baseDir = normalized;
    }

    public LocalArtifactStore(String baseDir) {
        this(Paths.get(baseDir == null ? "" : baseDir));
    }

    /** 存储根（绝对规范化路径）。 */
    public Path getBaseDir() {
        return baseDir;
    }

    @Override
    public String scheme() {
        return SCHEME_LOCAL;
    }

    @Override
    public OutputStream openOutputStream(String key) throws IOException {
        Path target = safeResolve(key);
        if (target.getParent() != null) {
            Files.createDirectories(target.getParent());
        }
        return Files.newOutputStream(target, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE);
    }

    @Override
    public InputStream openInputStream(String key) throws IOException {
        return Files.newInputStream(safeResolve(key), StandardOpenOption.READ);
    }

    @Override
    public boolean exists(String key) {
        try {
            return Files.isRegularFile(safeResolve(key));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    @Override
    public void delete(String key) throws IOException {
        Files.deleteIfExists(safeResolve(key));
    }

    @Override
    public String toUri(String key) {
        return scheme() + ":" + safeResolve(key).toString().substring(baseDir.toString().length() + 1);
    }

    @Override
    public String toKey(String uri) {
        if (uri == null) {
            throw new IllegalArgumentException("uri must not be null");
        }
        String prefix = scheme() + ":";
        if (!uri.startsWith(prefix)) {
            throw new IllegalArgumentException("unsupported uri scheme (expect '" + prefix + "'): " + uri);
        }
        String key = uri.substring(prefix.length());
        // key 必须能安全解析（同一套穿越防护）
        safeResolve(key);
        return key;
    }

    @Override
    public Path toLocalPath(String key) {
        return safeResolve(key);
    }

    /**
     * 把 key 解析为 baseDir 内的绝对路径；拒绝空值、绝对 key、null 字节与穿越。
     */
    private Path safeResolve(String key) {
        if (key == null || key.isEmpty()) {
            throw new IllegalArgumentException("key must not be blank");
        }
        if (key.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("key must not contain NUL bytes");
        }
        Path raw = Paths.get(key);
        if (raw.isAbsolute()) {
            throw new IllegalArgumentException("key must be relative: " + key);
        }
        Path resolved = baseDir.resolve(raw).normalize();
        if (!resolved.startsWith(baseDir)) {
            throw new IllegalArgumentException("key escapes base dir: " + key);
        }
        return resolved;
    }
}
