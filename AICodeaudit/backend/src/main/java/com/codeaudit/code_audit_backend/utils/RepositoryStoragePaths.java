package com.codeaudit.code_audit_backend.utils;

import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * {@code {uploadFilePath}/repositories} 目录的路径约定与创建。
 *
 * <p>落地布局：
 * <ul>
 *   <li>{@code repositories/{repoId}.git} — Git 裸镜像（{@link com.codeaudit.code_audit_backend.service.GitRepositoryExplorerService}）</li>
 *   <li>{@code repositories/{repoId}/cache/...} — 文件浏览缓存（{@link com.codeaudit.code_audit_backend.service.GitRepositoryCacheService}）</li>
 * </ul>
 */
public final class RepositoryStoragePaths {

    public static final String REPOSITORIES_SEGMENT = "repositories";

    private RepositoryStoragePaths() {
    }

    public static Path root(String uploadFilePath) {
        return Paths.get(uploadFilePath).resolve(REPOSITORIES_SEGMENT).normalize();
    }

    /**
     * 确保 {@code uploads/repositories} 存在；不存在则创建（含父级 upload 根目录）。
     */
    public static void ensureRootExists(String uploadFilePath) {
        FileSystemUtils.ensureDirectoryExists(root(uploadFilePath));
    }

    public static Path mirrorPath(String uploadFilePath, Long repoId) {
        return root(uploadFilePath).resolve(repoId + ".git");
    }

    public static Path repoDataDir(String uploadFilePath, Long repoId) {
        return root(uploadFilePath).resolve(String.valueOf(repoId));
    }
}
