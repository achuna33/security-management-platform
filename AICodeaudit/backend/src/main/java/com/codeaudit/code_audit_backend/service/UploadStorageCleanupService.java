package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.AuditTaskArtifactProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.utils.FileSystemUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 删除项目 / 代码仓库时，清理 uploadFilePath 下对应的落地文件。
 */
@Service
public class UploadStorageCleanupService {

    private static final Logger log = LoggerFactory.getLogger(UploadStorageCleanupService.class);
    private static final String GIT_SOURCE_CACHE_DIRECTORY = ".git-source-cache";

    private final FileInfoService fileInfoService;
    private final AuditTaskRepository auditTaskRepository;
    private final ProjectConfigRepository projectConfigRepository;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    public UploadStorageCleanupService(FileInfoService fileInfoService,
                                     AuditTaskRepository auditTaskRepository,
                                     ProjectConfigRepository projectConfigRepository) {
        this.fileInfoService = fileInfoService;
        this.auditTaskRepository = auditTaskRepository;
        this.projectConfigRepository = projectConfigRepository;
    }

    /**
     * 清理项目上传包等落地文件（不含 RAG/Dify，由 {@link ProjectDeletionCleanupService} 处理）。
     */
    public void purgeProjectStorage(Long projectId) {
        if (projectId == null) {
            return;
        }
        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        Set<String> fileUuids = new HashSet<String>();
        Set<String> filePaths = new HashSet<String>();
        if (projectConfig != null && StringUtils.hasText(projectConfig.getFileUuid())) {
            fileUuids.add(projectConfig.getFileUuid());
        }
        fileInfoService.getFileInfoByProjectId(projectId).ifPresent(fileInfo -> {
            if (StringUtils.hasText(fileInfo.getFileUuid())) {
                fileUuids.add(fileInfo.getFileUuid());
            }
            if (StringUtils.hasText(fileInfo.getFilePath())) {
                filePaths.add(fileInfo.getFilePath());
            }
        });
        List<AuditTaskArtifactProjection> tasks = auditTaskRepository.findArtifactsByProjectId(projectId);
        for (AuditTaskArtifactProjection task : tasks) {
            if (StringUtils.hasText(task.getFileUuid())) {
                fileUuids.add(task.getFileUuid());
            }
            if (StringUtils.hasText(task.getFilePath())) {
                filePaths.add(task.getFilePath());
            }
        }

        fileInfoService.deleteFileInfoByProjectId(projectId);
        for (String filePath : filePaths) {
            deleteUploadArtifactPath(filePath);
        }
        for (String fileUuid : fileUuids) {
            deleteUploadArtifactsByFileUuid(fileUuid);
        }
        deleteProjectGitSourceCache(projectId);
        log.info("[UploadCleanup] purged project upload files projectId={} paths={} uuids={}",
                projectId, filePaths.size(), fileUuids.size());
    }

    private void deleteProjectGitSourceCache(Long projectId) {
        Path cacheRoot = Paths.get(uploadFilePath).toAbsolutePath().normalize()
                .resolve(GIT_SOURCE_CACHE_DIRECTORY);
        Path projectCache = cacheRoot.resolve(String.valueOf(projectId)).normalize();
        if (!projectCache.startsWith(cacheRoot) || projectCache.equals(cacheRoot)) {
            log.warn("[UploadCleanup] 跳过非法 Git 源码缓存路径: {}", projectCache);
            return;
        }
        FileSystemUtils.deleteRecursively(projectCache);
    }

    private void deleteUploadArtifactPath(String filePath) {
        if (!StringUtils.hasText(filePath)) {
            return;
        }
        Path uploadRoot = Paths.get(uploadFilePath).toAbsolutePath().normalize();
        Path candidate = Paths.get(filePath).toAbsolutePath().normalize();
        if (!candidate.startsWith(uploadRoot) || candidate.equals(uploadRoot)) {
            log.warn("[UploadCleanup] 跳过上传目录外路径: {}", candidate);
            return;
        }
        FileSystemUtils.deleteRecursively(candidate);
    }

    /**
     * 按 fileUuid 删除 upload 根目录下可能存在的包（如 {uuid}.zip / {uuid}.jar）。
     */
    private void deleteUploadArtifactsByFileUuid(String fileUuid) {
        if (!StringUtils.hasText(fileUuid)) {
            return;
        }
        Path uploadRoot = Paths.get(uploadFilePath);
        if (Files.notExists(uploadRoot)) {
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(uploadRoot)) {
            for (Path entry : stream) {
                String name = entry.getFileName().toString();
                if (name.equals(fileUuid) || name.startsWith(fileUuid + ".")) {
                    FileSystemUtils.deleteRecursively(entry);
                }
            }
        } catch (IOException e) {
            log.warn("[UploadCleanup] 按 fileUuid 清理上传目录失败 fileUuid={}: {}", fileUuid, e.getMessage());
        }
    }
}
