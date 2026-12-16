package com.codeaudit.code_audit_backend.service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;

/**
 * 源码制品入库：本地上传与 URL 直链导入的统一入口。
 * 承载后缀白名单、传输完整性（SHA-256/大小）、魔数交叉校验、
 * 非 zip 容器（rar/tar 系/7z）归一化与 FileInfo 落库——
 * 安全关键逻辑单一事实源，两条接入链路不得各自实现。
 */
public interface ArtifactIngestService {

    /**
     * 从输入流入库一个源码制品。
     *
     * @param source           制品内容流（调用方负责关闭）
     * @param originalFilename 原始文件名（用于白名单后缀判定与展示回显）
     * @param projectId        关联项目；可为 null（未绑定项目的独立上传）
     * @param expectedSha256   客户端声明的 SHA-256；null/空白跳过该项校验
     * @param declaredSize     声明大小（字节）；传 -1 表示未知（跳过流大小一致性校验）
     */
    IngestResult ingest(InputStream source, String originalFilename, Long projectId,
                        String expectedSha256, long declaredSize) throws IOException;

    /** 入库结果：存储文件名（uuid.后缀，非 zip 容器已归一化为 .zip）与落库元数据。 */
    final class IngestResult {
        private final String filename;
        private final String originalFilename;
        private final Path filePath;
        private final long size;
        private final String contentSha256;
        private final String fileUuid;

        public IngestResult(String filename, String originalFilename, Path filePath,
                            long size, String contentSha256, String fileUuid) {
            this.filename = filename;
            this.originalFilename = originalFilename;
            this.filePath = filePath;
            this.size = size;
            this.contentSha256 = contentSha256;
            this.fileUuid = fileUuid;
        }

        public String getFilename() {
            return filename;
        }

        public String getOriginalFilename() {
            return originalFilename;
        }

        public Path getFilePath() {
            return filePath;
        }

        public long getSize() {
            return size;
        }

        public String getContentSha256() {
            return contentSha256;
        }

        public String getFileUuid() {
            return fileUuid;
        }
    }

    /** 传输完整性不符（400 类）：大小或 SHA-256 与声明不一致。 */
    class IntegrityMismatchException extends IOException {
        public IntegrityMismatchException(String message) {
            super(message);
        }
    }

    /** 内容与扩展名不符（400 类）：魔数交叉校验失败。 */
    class FormatMismatchException extends IOException {
        public FormatMismatchException(String message) {
            super(message);
        }
    }

    /** 非 zip 容器归一化（解压重打包）失败（400 类）。 */
    class NormalizeFailedException extends IOException {
        public NormalizeFailedException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
