package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.FileInfo;

import java.nio.file.Path;
import java.util.Optional;

/**
 * 上传制品完整性：记录 SHA-256，并在解析/扫描前校验磁盘文件未被篡改或损坏。
 */
public interface UploadArtifactIntegrityService {

    /**
     * 校验磁盘文件与 {@link FileInfo} 中记录的大小、SHA-256 一致。
     *
     * @throws IllegalStateException 校验失败
     */
    void assertIntact(Path artifactPath, FileInfo fileInfo);

    /**
     * 按 projectId 或 filename（含扩展名）解析 {@link FileInfo}。
     */
    Optional<FileInfo> resolveFileInfo(String filename, Long projectId);

    /**
     * 从 filename 提取 fileUuid（去扩展名）。
     */
    String fileUuidFromFilename(String filename);
}
