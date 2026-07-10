package com.codeaudit.code_audit_backend.utils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Resolves user-supplied upload filenames under a fixed upload root (path traversal safe).
 */
public final class UploadPathSecurity {

    private UploadPathSecurity() {
    }

    /**
     * @param uploadRoot configured upload directory
     * @param filename   relative name stored at upload time (e.g. UUID.jar)
     * @return normalized path guaranteed to stay under {@code uploadRoot} (file may not exist yet)
     */
    public static Path resolveUnderUploadRoot(String uploadRoot, String filename) throws IOException {
        if (filename == null || filename.trim().isEmpty()) {
            throw new IllegalArgumentException("filename 不能为空");
        }
        String normalizedName = filename.replace('\\', '/').trim();
        if (normalizedName.contains("..")) {
            throw new IllegalArgumentException("非法 filename");
        }
        if (normalizedName.startsWith("/") || normalizedName.contains(":")) {
            throw new IllegalArgumentException("非法 filename");
        }

        Path root = Paths.get(uploadRoot).toAbsolutePath().normalize();
        Files.createDirectories(root);
        Path resolved = root.resolve(normalizedName).normalize();
        if (!resolved.startsWith(root)) {
            throw new IllegalArgumentException("非法 filename");
        }
        return resolved;
    }

    /**
     * Like {@link #resolveUnderUploadRoot} but when the file exists, also checks the real path.
     */
    public static Path resolveExistingFileUnderUploadRoot(String uploadRoot, String filename) throws IOException {
        Path resolved = resolveUnderUploadRoot(uploadRoot, filename);
        if (!Files.exists(resolved)) {
            return resolved;
        }
        Path root = Paths.get(uploadRoot).toAbsolutePath().normalize();
        Path realRoot = root.toRealPath().normalize();
        Path realFile = resolved.toRealPath().normalize();
        if (!realFile.startsWith(realRoot)) {
            throw new IllegalArgumentException("非法 filename");
        }
        return realFile;
    }
}
