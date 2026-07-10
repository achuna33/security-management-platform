package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.git.GitTreeItemDTO;
import com.codeaudit.code_audit_backend.entity.RepositoryBranchCache;
import com.codeaudit.code_audit_backend.entity.RepositoryFileCache;
import com.codeaudit.code_audit_backend.repository.RepositoryBranchCacheRepository;
import com.codeaudit.code_audit_backend.repository.RepositoryFileCacheRepository;
import com.codeaudit.code_audit_backend.utils.FileSystemUtils;
import com.codeaudit.code_audit_backend.utils.RepositoryStoragePaths;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * 仓库目录树与文件内容磁盘/DB 缓存服务。
 *
 * <p>缓存策略：
 * <ul>
 *   <li>目录树元数据（路径、类型、大小、最近提交）存入 {@code repository_file_cache} 表。</li>
 *   <li>文件内容缓存到 {@code {uploadFilePath}/repositories/{repoId}/cache/{branch}/files/...}。</li>
 *   <li>分支最新 commit hash 存入 {@code repository_branch_cache}，用于判断是否需要刷新。</li>
 * </ul>
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class GitRepositoryCacheService {

    /** 默认文件树缓存有效期：1 小时 */
    private static final long TREE_CACHE_TTL_SECONDS = 3600L;

    private final RepositoryFileCacheRepository fileCacheRepository;
    private final RepositoryBranchCacheRepository branchCacheRepository;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    // -------------------------------------------------------------------------
    // 目录树元数据
    // -------------------------------------------------------------------------

    /**
     * 从 DB 缓存获取指定父路径下的直接子项列表。
     * @param path 父路径，空串表示根目录
     * @return 子项列表，如果缓存不存在或已过期返回 empty list
     */
    public List<GitTreeItemDTO> getCachedTree(Long repoId, String branch, String path) {
        List<RepositoryFileCache> rows;
        if (!StringUtils.hasText(path)) {
            rows = fileCacheRepository.findRootChildren(repoId, branch);
        } else {
            String prefix = path.endsWith("/") ? path : path + "/";
            // "deeper" pattern：含 prefix 且还有额外 / 的路径
            String deeper = prefix + "%/%";
            rows = fileCacheRepository.findDirectChildren(repoId, branch, prefix, deeper);
        }

        if (rows.isEmpty()) return Collections.emptyList();

        // 检查是否 stale
        boolean anyStale = rows.stream().anyMatch(r -> "stale".equals(r.getCacheStatus()));
        if (anyStale) {
            log.debug("[FileCache] stale entries for repoId={} branch={} path={}", repoId, branch, path);
            return Collections.emptyList();
        }

        List<GitTreeItemDTO> result = new ArrayList<>();
        for (RepositoryFileCache row : rows) {
            result.add(toDTO(row));
        }
        result.sort(new Comparator<GitTreeItemDTO>() {
            @Override
            public int compare(GitTreeItemDTO a, GitTreeItemDTO b) {
                if ("tree".equals(a.getType()) && !"tree".equals(b.getType())) return -1;
                if (!"tree".equals(a.getType()) && "tree".equals(b.getType())) return 1;
                return a.getName().compareToIgnoreCase(b.getName());
            }
        });
        return result;
    }

    /**
     * 将目录树条目列表写入 DB 缓存（upsert）。
     */
    @Transactional
    public void putCachedTree(Long repoId, String branch, List<GitTreeItemDTO> items) {
        if (items == null || items.isEmpty()) return;
        LocalDateTime now = LocalDateTime.now();
        for (GitTreeItemDTO item : items) {
            Optional<RepositoryFileCache> existing = fileCacheRepository
                    .findByRepositoryIdAndBranchAndPath(repoId, branch, item.getPath());
            if (existing.isPresent()) {
                RepositoryFileCache row = existing.get();
                updateFromDTO(row, item, now);
                fileCacheRepository.save(row);
            } else {
                fileCacheRepository.save(buildFromDTO(repoId, branch, item, now));
            }
        }
        log.debug("[FileCache] cached tree: repoId={} branch={} count={}", repoId, branch, items.size());
    }

    // -------------------------------------------------------------------------
    // 文件内容磁盘缓存
    // -------------------------------------------------------------------------

    /**
     * 从磁盘缓存读取文件内容字节。
     * @return 文件字节，如果缓存不存在返回 null
     */
    public byte[] getCachedFileBytes(Long repoId, String branch, String filePath) {
        Path cached = fileCachePath(repoId, branch, filePath);
        if (!Files.exists(cached)) return null;
        try {
            return Files.readAllBytes(cached);
        } catch (IOException e) {
            log.warn("[FileCache] failed to read cached file: {}", cached, e);
            return null;
        }
    }

    /**
     * 将文件内容写入磁盘缓存。
     */
    public void putCachedFileBytes(Long repoId, String branch, String filePath, byte[] bytes) {
        RepositoryStoragePaths.ensureRootExists(uploadFilePath);
        Path cached = fileCachePath(repoId, branch, filePath);
        try {
            Files.createDirectories(cached.getParent());
            Files.write(cached, bytes);
            log.debug("[FileCache] cached file: repoId={} branch={} path={}", repoId, branch, filePath);
        } catch (IOException e) {
            log.warn("[FileCache] failed to write cached file: {}", cached, e);
        }
    }

    // -------------------------------------------------------------------------
    // 分支 commit 状态（用于判断是否需要刷新文件缓存）
    // -------------------------------------------------------------------------

    /**
     * 获取上次缓存时记录的分支最新 commit hash。
     */
    public Optional<String> getCachedBranchCommit(Long repoId, String branch) {
        return branchCacheRepository.findByRepositoryIdAndBranchName(repoId, branch)
                .map(RepositoryBranchCache::getLastCommitHash);
    }

    /**
     * 更新分支 commit 缓存，并将该分支的所有文件树条目标记为 stale，同时清除磁盘文件缓存。
     */
    @Transactional
    public void refreshBranchCache(Long repoId, String branch, String newCommitHash) {
        LocalDateTime now = LocalDateTime.now();
        // 更新分支 commit 记录
        RepositoryBranchCache bc = branchCacheRepository
                .findByRepositoryIdAndBranchName(repoId, branch)
                .orElseGet(RepositoryBranchCache::new);
        bc.setRepositoryId(repoId);
        bc.setBranchName(branch);
        bc.setLastCommitHash(newCommitHash);
        bc.setLastCommitTime(now);
        bc.setCacheTime(now);
        branchCacheRepository.save(bc);

        // 标记文件树 stale
        int marked = fileCacheRepository.markStale(repoId, branch);

        // 清除磁盘文件缓存目录
        deleteFileCacheDir(repoId, branch);

        log.info("[FileCache] branch refreshed: repoId={} branch={} newHash={} staleRows={}",
                repoId, branch, newCommitHash, marked);
    }

    /**
     * 删除某仓库的全部缓存（DB + 磁盘），用于仓库删除时。
     */
    @Transactional
    public void evictAll(Long repoId) {
        purgeRepositoryStorage(repoId);
    }

    /**
     * 删除代码仓库在 uploadFilePath/repositories 下的全部落地数据（缓存目录 + 裸镜像）。
     */
    @Transactional
    public void purgeRepositoryStorage(Long repoId) {
        if (repoId == null) {
            return;
        }
        fileCacheRepository.deleteByRepositoryId(repoId);
        branchCacheRepository.deleteByRepositoryId(repoId);
        deleteRepoCacheDir(repoId);
        FileSystemUtils.deleteRecursively(RepositoryStoragePaths.mirrorPath(uploadFilePath, repoId));
        FileSystemUtils.deleteRecursively(RepositoryStoragePaths.repoDataDir(uploadFilePath, repoId));
        log.info("[FileCache] purged repository storage repoId={}", repoId);
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private Path fileCachePath(Long repoId, String branch, String filePath) {
        // 将 branch 中的 / 替换为 __ 避免路径歧义
        String safeBranch = branch.replace("/", "__");
        return RepositoryStoragePaths.repoDataDir(uploadFilePath, repoId)
                .resolve("cache")
                .resolve(safeBranch)
                .resolve("files")
                .resolve(filePath);
    }

    private void deleteFileCacheDir(Long repoId, String branch) {
        String safeBranch = branch.replace("/", "__");
        Path dir = RepositoryStoragePaths.repoDataDir(uploadFilePath, repoId)
                .resolve("cache")
                .resolve(safeBranch);
        deleteRecursively(dir);
    }

    private void deleteRepoCacheDir(Long repoId) {
        Path dir = RepositoryStoragePaths.repoDataDir(uploadFilePath, repoId).resolve("cache");
        deleteRecursively(dir);
    }

    private void deleteRecursively(Path path) {
        FileSystemUtils.deleteRecursively(path);
    }

    private GitTreeItemDTO toDTO(RepositoryFileCache row) {
        return GitTreeItemDTO.builder()
                .name(row.getName())
                .path(row.getPath())
                .type("directory".equals(row.getType()) ? "tree" : "blob")
                .size(row.getSize() != null ? row.getSize() : 0L)
                .lastCommitHash(row.getLastCommitHash())
                .lastCommitMessage(row.getLastCommitMessage())
                .lastCommitAuthor(row.getLastCommitAuthor())
                .lastCommitTime(row.getLastCommitTime() != null
                        ? row.getLastCommitTime().toString() : null)
                .build();
    }

    private void updateFromDTO(RepositoryFileCache row, GitTreeItemDTO dto, LocalDateTime now) {
        row.setName(dto.getName());
        row.setType("tree".equals(dto.getType()) ? "directory" : "file");
        row.setSize(dto.getSize());
        row.setLastCommitHash(dto.getLastCommitHash());
        row.setLastCommitMessage(dto.getLastCommitMessage());
        row.setLastCommitAuthor(dto.getLastCommitAuthor());
        row.setLastCommitTime(parseDateTime(dto.getLastCommitTime()));
        row.setCacheStatus("fresh");
        row.setUpdateTime(now);
    }

    private RepositoryFileCache buildFromDTO(Long repoId, String branch, GitTreeItemDTO dto, LocalDateTime now) {
        return RepositoryFileCache.builder()
                .repositoryId(repoId)
                .branch(branch)
                .path(dto.getPath())
                .name(dto.getName())
                .type("tree".equals(dto.getType()) ? "directory" : "file")
                .size(dto.getSize())
                .lastCommitHash(dto.getLastCommitHash())
                .lastCommitMessage(dto.getLastCommitMessage())
                .lastCommitAuthor(dto.getLastCommitAuthor())
                .lastCommitTime(parseDateTime(dto.getLastCommitTime()))
                .cacheStatus("fresh")
                .createTime(now)
                .updateTime(now)
                .build();
    }

    private LocalDateTime parseDateTime(String iso) {
        if (!StringUtils.hasText(iso)) return null;
        try {
            return LocalDateTime.parse(iso, DateTimeFormatter.ISO_DATE_TIME);
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
