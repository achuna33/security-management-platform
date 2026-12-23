package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import com.codeaudit.common.artifact.ArtifactStore;
import com.codeaudit.common.error.AppException;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Optional;
import java.util.UUID;

/**
 * CI 制品接入：上传 zip/jar → 绑定 project_config.file_uuid → 创建扫描任务。
 */
@Service
@RequiredArgsConstructor
public class ScanArtifactIngestService {

    private static final Logger log = LoggerFactory.getLogger(ScanArtifactIngestService.class);

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    private final FileInfoService fileInfoService;
    private final UploadArtifactIntegrityService uploadArtifactIntegrityService;
    private final ProjectConfigRepository projectConfigRepository;
    private final ScanPipelineService scanPipelineService;
    private final ArtifactStoredDualPublisher artifactStoredDualPublisher;
    private final ArtifactStore artifactStore;
    private final UploadLimitResolver uploadLimitResolver;

    public ScanTaskCreateResult ingest(
            MultipartFile file,
            Long projectId,
            String revision,
            String engine,
            String name,
            Integer timeoutSeconds,
            Boolean overwrite,
            Boolean skipCallGraph,
            String contentSha256,
            Boolean force,
            String scanMode,
            Long baseTaskId,
            String baseRevision,
            String branchName,
            String parentRevision,
            Long parentTaskId,
            java.util.List<String> changedFiles) throws IOException {

        if (projectId == null) {
            throw new IllegalArgumentException("projectId 不能为空");
        }
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("file 不能为空");
        }
        if (!StringUtils.hasText(revision)) {
            throw new IllegalArgumentException("revision 不能为空（CI 请传 commit SHA）");
        }

        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        if (projectConfig == null) {
            throw new IllegalStateException("项目配置不存在，请先在平台完成项目配置");
        }

        StoredArtifact artifact = storeArtifact(file, projectId, contentSha256);
        // M1 事件链生产侧：制品入库完成双写 evt.artifact.stored（旁路，失败不影响主流程）
        artifactStoredDualPublisher.publishIfEnabled(projectId, artifact.getUniqueFilename(),
                artifact.getContentSha256(), artifact.getSize(), file.getOriginalFilename());
        bindArtifactToProject(projectId, artifact.getUniqueFilename());

        ScanTaskCreateRequest request = buildIngestRequest(
                projectId, revision, engine, name, timeoutSeconds, overwrite, skipCallGraph, force,
                scanMode, baseTaskId, baseRevision, branchName, parentRevision, parentTaskId, changedFiles);
        request.setContentSha256(artifact.getContentSha256());
        ScanTaskCreateResult replay = scanPipelineService.tryReplayExistingTask(request);
        if (replay != null) {
            log.info("CI ingest replayed existing task projectId={} revision={} artifactSha256={} taskId={}",
                    projectId, revision, artifact.getContentSha256(), replay.getTask().getId());
            return replay;
        }

        ScanTaskCreateResult result = scanPipelineService.createScanTaskResult(request);
        log.info("CI ingest completed projectId={} revision={} artifact={} taskId={} replayed={}",
                projectId, revision, artifact.getUniqueFilename(), result.getTask().getId(), result.isReplayed());
        return result;
    }

    private ScanTaskCreateRequest buildIngestRequest(
            Long projectId,
            String revision,
            String engine,
            String name,
            Integer timeoutSeconds,
            Boolean overwrite,
            Boolean skipCallGraph,
            Boolean force,
            String scanMode,
            Long baseTaskId,
            String baseRevision,
            String branchName,
            String parentRevision,
            Long parentTaskId,
            java.util.List<String> changedFiles) {
        ScanTaskCreateRequest request = new ScanTaskCreateRequest();
        request.setProjectId(projectId);
        request.setRevision(revision.trim());
        request.setEngine(engine);
        request.setName(StringUtils.hasText(name) ? name.trim()
                : "CI-" + revision.trim().substring(0, Math.min(8, revision.trim().length())));
        request.setTimeoutSeconds(timeoutSeconds);
        request.setOverwrite(overwrite != null ? overwrite : Boolean.FALSE);
        request.setSkipCallGraph(skipCallGraph);
        request.setTriggerSource("ci-ingest");
        request.setForce(force);
        request.setScanMode(StringUtils.hasText(scanMode) ? scanMode.trim() : com.codeaudit.code_audit_backend.scan.incremental.ScanOptions.MODE_AUTO);
        request.setBaseTaskId(baseTaskId);
        request.setBaseRevision(baseRevision);
        request.setBranchName(normalizeOptional(branchName));
        request.setParentRevision(normalizeOptional(parentRevision));
        request.setParentTaskId(parentTaskId);
        request.setChangedFiles(changedFiles);
        return request;
    }

    private String normalizeOptional(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }

    private void bindArtifactToProject(Long projectId, String uniqueFilename) {
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null) {
            throw new IllegalStateException("项目配置不存在: " + projectId);
        }
        config.setFileUuid(uniqueFilename);
        projectConfigRepository.save(config);
    }

    private StoredArtifact storeArtifact(MultipartFile file, Long projectId, String expectedSha256)
            throws IOException {
        String originalFilename = file.getOriginalFilename();
        String fileExtension = originalFilename != null && originalFilename.contains(".")
                ? originalFilename.substring(originalFilename.lastIndexOf('.'))
                : ".zip";
        String uniqueFilename = UUID.randomUUID().toString() + fileExtension;
        // 写经 ArtifactStore（local=本地；s3=写穿对象存储+本地缓存），路径仅为本地缓存布局
        Path filePath = Paths.get(uploadFilePath, uniqueFilename);

        // 平台上限（平台设置「上传限制」）：与 ArtifactIngestServiceImpl 同口径——声明大小超限未写盘即拒，
        // 拿不到可信声明大小时按实际读到的字节数在拷贝循环里熔断。
        long limitBytes = uploadLimitResolver.maxBytes();
        if (file.getSize() > limitBytes) {
            throw uploadLimitResolver.limitExceeded(file.getSize());
        }

        MessageDigest digest = FileContentHashUtil.newDigest();
        long totalBytesRead = 0;
        try (InputStream inputStream = file.getInputStream();
                OutputStream outputStream = artifactStore.openOutputStream(uniqueFilename)) {
            byte[] buffer = new byte[8192];
            int bytesRead;
            while ((bytesRead = inputStream.read(buffer)) != -1) {
                if (totalBytesRead + bytesRead > limitBytes) {
                    throw uploadLimitResolver.limitExceeded(totalBytesRead + bytesRead);
                }
                outputStream.write(buffer, 0, bytesRead);
                FileContentHashUtil.updateDigest(digest, buffer, 0, bytesRead);
                totalBytesRead += bytesRead;
            }
        } catch (AppException limitExceeded) {
            deleteArtifactQuietly(uniqueFilename);
            throw limitExceeded;
        }

        String contentSha256 = FileContentHashUtil.toHex(digest.digest());
        if (file.getSize() >= 0 && totalBytesRead != file.getSize()) {
            artifactStore.delete(uniqueFilename);
            throw new IllegalStateException("上传流大小与声明不一致");
        }
        if (StringUtils.hasText(expectedSha256)
                && !FileContentHashUtil.matches(expectedSha256, contentSha256)) {
            artifactStore.delete(uniqueFilename);
            throw new IllegalStateException("contentSha256 与服务端计算结果不一致");
        }

        FileInfo probe = new FileInfo();
        probe.setContentSha256(contentSha256);
        probe.setFileSize(totalBytesRead);
        uploadArtifactIntegrityService.assertIntact(filePath, probe);

        FileInfo fileInfo = buildFileInfoRecord(
                projectId, originalFilename, file.getContentType(), filePath, uniqueFilename, totalBytesRead, contentSha256);
        fileInfoService.saveFileInfo(fileInfo);

        return new StoredArtifact(uniqueFilename, contentSha256, totalBytesRead);
    }

    private void deleteArtifactQuietly(String key) {
        try {
            artifactStore.delete(key);
        } catch (Exception ignored) {
        }
    }

    private FileInfo buildFileInfoRecord(
            Long projectId,
            String originalFilename,
            String contentType,
            Path filePath,
            String uniqueFilename,
            long totalBytesRead,
            String contentSha256) {
        String fileUuid = uniqueFilename.substring(0, uniqueFilename.lastIndexOf('.'));
        FileInfo fileInfo;
        if (projectId != null) {
            Optional<FileInfo> existingFileInfo = fileInfoService.getFileInfoByProjectId(projectId);
            if (existingFileInfo.isPresent()) {
                fileInfo = existingFileInfo.get();
                if (StringUtils.hasText(fileInfo.getFilePath())
                        && !Paths.get(fileInfo.getFilePath()).equals(filePath)) {
                    log.debug("保留历史上传制品供增量基线使用: {}", fileInfo.getFilePath());
                }
            } else {
                fileInfo = new FileInfo();
                fileInfo.setProjectId(projectId);
            }
        } else {
            fileInfo = new FileInfo();
        }
        fileInfo.setFileUuid(fileUuid);
        fileInfo.setOriginalFilename(originalFilename);
        fileInfo.setFileSize(totalBytesRead);
        fileInfo.setFileType(contentType);
        fileInfo.setFilePath(filePath.toString());
        fileInfo.setContentSha256(contentSha256);
        return fileInfo;
    }

    @lombok.Value
    private static class StoredArtifact {
        String uniqueFilename;
        String contentSha256;
        long size;
    }
}
