package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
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

/**
 * 删除项目 / 代码仓库时，清理 uploadFilePath 下对应的落地文件。
 */
@Service
public class UploadStorageCleanupService {

    private static final Logger log = LoggerFactory.getLogger(UploadStorageCleanupService.class);

    private final FileInfoService fileInfoService;
    private final ProjectConfigRepository projectConfigRepository;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    public UploadStorageCleanupService(FileInfoService fileInfoService,
                                     ProjectConfigRepository projectConfigRepository) {
        this.fileInfoService = fileInfoService;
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
        String fileUuid = projectConfig != null ? projectConfig.getFileUuid() : null;

        fileInfoService.deleteFileInfoByProjectId(projectId);
        deleteUploadArtifactsByFileUuid(fileUuid);
        log.info("[UploadCleanup] purged project upload files projectId={}", projectId);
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
