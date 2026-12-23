package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.ArtifactIngestService;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import com.codeaudit.common.artifact.ArtifactStore;
import com.codeaudit.common.error.AppException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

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
 * 源码制品入库实现：后缀白名单 → ArtifactStore 写入（边写边哈希）→ 传输完整性校验 →
 * 魔数交叉校验 → 非 zip 容器归一化 → 完整性探针 → FileInfo 落库。
 * 本地上传与 URL 导入共用本实现，任何一侧的防护调整自动同步另一侧。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ArtifactIngestServiceImpl implements ArtifactIngestService {

    /** 归一化解压条目数上限（与 ai.audit.code-store-max-entries 源码条目口径一致）。 */
    private static final int MAX_ARCHIVE_ENTRIES = 200000;

    private final FileInfoService fileInfoService;
    private final UploadArtifactIntegrityService uploadArtifactIntegrityService;
    private final ArtifactStore artifactStore;
    private final UploadLimitResolver uploadLimitResolver;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    /** 归一化解压总量上限（复用 Git 源码包口径，默认 2048MB）。 */
    @Value("${git-source.package.max-source-size-mb:2048}")
    private long maxSourceSizeMb;

    @Override
    public IngestResult ingest(InputStream source, String originalFilename, Long projectId,
                               String expectedSha256, long declaredSize) throws IOException {
        String fileExtension = resolveWhitelistedExtension(originalFilename);
        String uuid = UUID.randomUUID().toString();
        String uniqueFilename = uuid + fileExtension;
        Path filePath = Paths.get(uploadFilePath, uniqueFilename);

        // 平台上限（平台设置「上传限制」）。声明大小已超限的还没写盘就拒；预检过滤器按 Content-Length
        // 拦在更前面，这里兜住它漏掉的部分（chunked 传输、URL 导入拿不到声明大小）。
        long limitBytes = uploadLimitResolver.maxBytes();
        if (declaredSize > limitBytes) {
            throw uploadLimitResolver.limitExceeded(declaredSize);
        }

        MessageDigest digest = FileContentHashUtil.newDigest();
        long totalBytesRead = 0;
        try (InputStream inputStream = source;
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
        try {
            if (declaredSize >= 0 && totalBytesRead != declaredSize) {
                throw new IntegrityMismatchException("上传流大小与声明不一致（期望 "
                        + declaredSize + " 字节，实际写入 " + totalBytesRead + " 字节），请重试");
            }
            if (StringUtils.hasText(expectedSha256)
                    && !FileContentHashUtil.matches(expectedSha256, contentSha256)) {
                throw new IntegrityMismatchException(
                        "客户端 SHA-256 与服务端计算结果不一致，文件可能在传输中损坏，请重试");
            }

            // 魔数交叉校验：拦截伪装扩展名（如 zip 改名 .tar.gz）；签名缺失（v7 tar 等）不拦
            ArchiveFormat detectedFormat = ArchiveTypeUtil.detectByFilename(uniqueFilename);
            ArchiveFormat magicFormat = ArchiveTypeUtil.detectByMagic(filePath);
            if (ArchiveTypeUtil.magicConflictsWithExtension(magicFormat, detectedFormat)) {
                log.warn("上传格式与魔数不符已拒绝: name={} ext={} magic={}",
                        originalFilename, detectedFormat, magicFormat);
                throw new FormatMismatchException("文件内容与扩展名不符（扩展名判定 " + detectedFormat
                        + "，内容签名判定 " + magicFormat + "），请确认后重新打包上传");
            }

            // 非 zip 容器（rar/tar 系/7z）归一化为 zip：受解压限额约束，转换后按新制品口径记录哈希/大小
            if (detectedFormat != ArchiveFormat.UNKNOWN
                    && !ArchiveTypeUtil.isZipContainer(detectedFormat)) {
                String normalizedFilename = uuid + ".zip";
                try {
                    try (OutputStream normalizedOut = artifactStore.openOutputStream(normalizedFilename)) {
                        ArchiveResolver.normalizeArchiveToZip(filePath, normalizedOut,
                                Math.max(1L, maxSourceSizeMb) * 1024L * 1024L, MAX_ARCHIVE_ENTRIES);
                    }
                } catch (IOException | RuntimeException normalizeFailure) {
                    throw new NormalizeFailedException("源码包解压失败（" + detectedFormat + "）："
                            + normalizeFailure.getMessage()
                            + "。请确认压缩包未损坏、未加密，且不超过解压限额", normalizeFailure);
                }
                deleteArtifactQuietly(uniqueFilename);
                uniqueFilename = normalizedFilename;
                filePath = Paths.get(uploadFilePath, uniqueFilename);
                contentSha256 = FileContentHashUtil.sha256Hex(filePath);
                totalBytesRead = Files.size(filePath);
                log.info("上传包已归一化为 zip: original={} normalized={} size={}",
                        originalFilename, uniqueFilename, totalBytesRead);
            }

            uploadArtifactIntegrityService.assertIntact(filePath,
                    buildProbeFileInfo(contentSha256, totalBytesRead));

            FileInfo fileInfo = buildFileInfoRecord(projectId, originalFilename, filePath,
                    uniqueFilename, totalBytesRead, contentSha256);
            fileInfoService.saveFileInfo(fileInfo);
            return new IngestResult(uniqueFilename, originalFilename, filePath,
                    totalBytesRead, contentSha256, fileInfo.getFileUuid());
        } catch (IOException | RuntimeException failure) {
            deleteArtifactQuietly(uniqueFilename);
            throw failure;
        }
    }

    /**
     * 上传后缀白名单：返回命中的规范化后缀（复合后缀如 ".tar.gz" 整体匹配）。
     * 无扩展名沿用历史行为默认 ".jar"；扩展名不在白名单直接拒绝（此前仅靠前端 accept 约束）。
     */
    private static String resolveWhitelistedExtension(String originalFilename) {
        String canonical = ArchiveTypeUtil.extractArchiveSuffix(originalFilename);
        if (canonical != null) {
            return canonical;
        }
        boolean hasExtension = originalFilename != null && originalFilename.lastIndexOf('.') != -1;
        if (!hasExtension) {
            return ".jar";
        }
        throw new IllegalArgumentException("不支持的上传格式: "
                + originalFilename.substring(originalFilename.lastIndexOf('.'))
                + "，支持 " + ArchiveTypeUtil.whitelistedSuffixesForMessage());
    }

    private FileInfo buildFileInfoRecord(Long projectId, String originalFilename,
            Path filePath, String uniqueFilename, long totalBytesRead, String contentSha256) {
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
        fileInfo.setFileType("application/zip");
        fileInfo.setFilePath(filePath.toString());
        fileInfo.setContentSha256(contentSha256);
        return fileInfo;
    }

    private static FileInfo buildProbeFileInfo(String contentSha256, long size) {
        FileInfo probe = new FileInfo();
        probe.setContentSha256(contentSha256);
        probe.setFileSize(size);
        return probe;
    }

    private void deleteArtifactQuietly(String key) {
        if (key == null || key.isEmpty()) {
            return;
        }
        try {
            artifactStore.delete(key);
        } catch (Exception ignored) {
        }
    }
}
