package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.inspect.GoSymbolNavigationService;
import com.codeaudit.code_audit_backend.utils.UploadPathSecurity;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.common.artifact.ArtifactStore;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveJars;

/**
 * Go「跳转到定义」门面（Inspect SPI：Server 读归档字节 + 转发 Worker symbol-at +
 * 聚合 Neo4j 符号消歧，见 docs/go-code-audit-tabs-design.md §9 B3）。
 * 与 jar-file-ast 同构：Worker 失败不 500，以 found=false + reason 带内返回。
 */
@RestController
@RequestMapping("/api/files")
@RequiredArgsConstructor
public class GoNavigationController {

    private static final Logger log = LoggerFactory.getLogger(GoNavigationController.class);

    /** 与 Worker 侧 symbolnav.MaxSourceBytes 对齐（512 KiB）。 */
    private static final int MAX_GO_SOURCE_BYTES = 512 * 1024;

    private final GoSymbolNavigationService goSymbolNavigationService;
    private final ArtifactStore artifactStore;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    @GetMapping("/go-definition")
    public ResponseEntity<Map<String, Object>> goDefinition(
            @RequestParam String filename,
            @RequestParam String entryName,
            @RequestParam int offset,
            @RequestParam Long projectId) {
        if (projectId == null) {
            throw new AppException(ErrorCode.BAD_REQUEST, "projectId 不能为空", null, null);
        }
        try {
            // 安全校验沿用 UploadPathSecurity；解析经 ArtifactStore 物化桥（s3 缓存缺失自动回源）
            UploadPathSecurity.resolveUnderUploadRoot(uploadFilePath, filename);
            Path archivePath = artifactStore.toLocalPath(filename.trim().replace('\\', '/'));
            if (!Files.exists(archivePath)) {
                throw new AppException(ErrorCode.BAD_REQUEST, "归档不存在: " + filename, null, null);
            }
            String sourceText = readEntryText(archivePath, entryName);
            return ResponseEntity.ok(
                    goSymbolNavigationService.resolve(projectId, entryName, sourceText, offset));
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IOException e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    private String readEntryText(Path archivePath, String entryName) throws IOException {
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(archivePath);
                ZipFile jarFile = ArchiveJars.open(handle.getEffectivePath().toFile())) {
            ZipEntry entry = ArchiveEntryUtils.findJarEntry(jarFile, entryName.replace('\\', '/'));
            if (entry == null) {
                throw new AppException(ErrorCode.BAD_REQUEST, "归档内未找到条目: " + entryName, null, null);
            }
            byte[] bytes;
            try (InputStream stream = jarFile.getInputStream(entry)) {
                bytes = ArchiveEntryUtils.readAllBytes(stream);
            }
            if (bytes.length > MAX_GO_SOURCE_BYTES) {
                throw new AppException(ErrorCode.BAD_REQUEST,
                        "该 .go 文件超过 512 KiB，无法做偏移级符号解析", null, null);
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }
}
