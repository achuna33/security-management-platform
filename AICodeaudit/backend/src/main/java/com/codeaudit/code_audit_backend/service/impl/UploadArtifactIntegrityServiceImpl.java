package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

@Service
@RequiredArgsConstructor
@Slf4j
public class UploadArtifactIntegrityServiceImpl implements UploadArtifactIntegrityService {

    private final FileInfoService fileInfoService;

    @Override
    public void assertIntact(Path artifactPath, FileInfo fileInfo) {
        if (artifactPath == null || !Files.isRegularFile(artifactPath)) {
            throw new IllegalStateException("制品文件不存在或不可读: " + artifactPath);
        }
        if (fileInfo == null) {
            log.warn("未找到文件元数据，跳过完整性校验: {}", artifactPath);
            return;
        }
        String expectedHash = fileInfo.getContentSha256();
        if (!StringUtils.hasText(expectedHash)) {
            log.warn("文件 {} 无 contentSha256 记录（历史数据），跳过哈希校验", fileInfo.getFileUuid());
            return;
        }
        try {
            long actualSize = Files.size(artifactPath);
            Long recordedSize = fileInfo.getFileSize();
            if (recordedSize != null && actualSize != recordedSize.longValue()) {
                throw new IllegalStateException(String.format(
                        "文件完整性校验失败：大小不一致（期望 %d 字节，实际 %d 字节），请重新上传。fileUuid=%s",
                        recordedSize, actualSize, fileInfo.getFileUuid()));
            }
            String actualHash = FileContentHashUtil.sha256Hex(artifactPath);
            if (!FileContentHashUtil.matches(expectedHash, actualHash)) {
                throw new IllegalStateException(String.format(
                        "文件完整性校验失败：SHA-256 不匹配，文件可能已损坏或被篡改，请重新上传。fileUuid=%s",
                        fileInfo.getFileUuid()));
            }
            log.debug("文件完整性校验通过: fileUuid={} path={}", fileInfo.getFileUuid(), artifactPath);
        } catch (IOException e) {
            throw new IllegalStateException("文件完整性校验失败：无法读取文件 " + artifactPath + ": " + e.getMessage(), e);
        }
    }

    @Override
    public Optional<FileInfo> resolveFileInfo(String filename, Long projectId) {
        if (projectId != null) {
            Optional<FileInfo> byProject = fileInfoService.getFileInfoByProjectId(projectId);
            if (byProject.isPresent()) {
                return byProject;
            }
        }
        if (StringUtils.hasText(filename)) {
            return fileInfoService.getFileInfoByUuid(fileUuidFromFilename(filename));
        }
        return Optional.empty();
    }

    @Override
    public String fileUuidFromFilename(String filename) {
        if (filename == null) {
            return "";
        }
        String normalized = filename.replace('\\', '/');
        int slash = normalized.lastIndexOf('/');
        if (slash >= 0) {
            normalized = normalized.substring(slash + 1);
        }
        int dot = normalized.lastIndexOf('.');
        return dot > 0 ? normalized.substring(0, dot) : normalized;
    }
}
