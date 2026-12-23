package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.ArtifactIngestService;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import com.codeaudit.common.artifact.LocalArtifactStore;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.when;

/**
 * 制品入库统一入口测试：后缀白名单、非 zip 容器归一化（tar.gz → zip）、
 * 声明大小/SHA 校验与伪装扩展名拒绝、平台上传上限。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ArtifactIngestServiceImplTest {

    @TempDir
    Path tmp;

    @Mock
    private FileInfoService fileInfoService;
    @Mock
    private UploadArtifactIntegrityService uploadArtifactIntegrityService;
    @Mock
    private UploadLimitResolver uploadLimitResolver;

    private ArtifactIngestServiceImpl service;
    private Path uploadsDir;

    @BeforeEach
    void setUp() throws Exception {
        uploadsDir = tmp.resolve("uploads");
        Files.createDirectories(uploadsDir);
        service = new ArtifactIngestServiceImpl(
                fileInfoService, uploadArtifactIntegrityService,
                new LocalArtifactStore(uploadsDir.toString()), uploadLimitResolver);
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadsDir.toString());
        ReflectionTestUtils.setField(service, "maxSourceSizeMb", 2048L);

        when(uploadLimitResolver.maxBytes()).thenReturn(2048L * 1024 * 1024);
        when(uploadLimitResolver.limitExceeded(anyLong())).thenAnswer(invocation ->
                new AppException(ErrorCode.PAYLOAD_TOO_LARGE, "代码包超过平台上限", null));
        when(fileInfoService.getFileInfoByProjectId(anyLong())).thenReturn(Optional.<FileInfo>empty());
        doNothing().when(uploadArtifactIntegrityService).assertIntact(any(Path.class), any(FileInfo.class));
    }

    @Test
    void ingestsZipAsIs() throws Exception {
        byte[] zip = zipBytes("a.txt", "hello");
        ArtifactIngestService.IngestResult result = service.ingest(
                new ByteArrayInputStream(zip), "src.zip", 1L, null, zip.length);
        assertTrue(result.getFilename().endsWith(".zip"));
        assertEquals(zip.length, result.getSize());
        assertTrue(Files.isRegularFile(uploadsDir.resolve(result.getFilename())));
    }

    @Test
    void normalizesTarGzToZip() throws Exception {
        byte[] tarGz = tarGzBytes("src/Main.java", "class Main {}");
        ArtifactIngestService.IngestResult result = service.ingest(
                new ByteArrayInputStream(tarGz), "proj.tar.gz", 2L, null, tarGz.length);
        assertTrue(result.getFilename().endsWith(".zip"), "应归一化为 uuid.zip");
        try (ZipFile zip = new ZipFile(uploadsDir.resolve(result.getFilename()).toFile())) {
            ZipEntry entry = zip.getEntry("src/Main.java");
            assertTrue(entry != null, "归一化 zip 应包含源码条目");
        }
        // 原始 tar.gz 制品应被清理
        assertEquals(0, countFilesWithSuffix(".tar.gz"));
    }

    @Test
    void rejectsUnknownExtension() {
        assertThrows(IllegalArgumentException.class, () -> service.ingest(
                new ByteArrayInputStream(new byte[]{'a'}), "notes.txt", null, null, 1));
    }

    @Test
    void extensionLessFileFallsBackToJar() throws Exception {
        byte[] zip = zipBytes("a.txt", "hello");
        ArtifactIngestService.IngestResult result = service.ingest(
                new ByteArrayInputStream(zip), "Dockerfile", null, null, zip.length);
        assertTrue(result.getFilename().endsWith(".jar"));
    }

    @Test
    void rejectsDisguisedExtension() throws Exception {
        byte[] zip = zipBytes("a.txt", "hello"); // zip 内容伪装 .tar.gz
        assertThrows(ArtifactIngestService.FormatMismatchException.class, () -> service.ingest(
                new ByteArrayInputStream(zip), "fake.tar.gz", null, null, zip.length));
        assertEquals(0, countFilesWithSuffix(".tar.gz"));
    }

    @Test
    void rejectsDeclaredSizeMismatch() throws Exception {
        byte[] zip = zipBytes("a.txt", "hello");
        assertThrows(ArtifactIngestService.IntegrityMismatchException.class, () -> service.ingest(
                new ByteArrayInputStream(zip), "src.zip", null, null, zip.length + 1));
    }

    @Test
    void rejectsDeclaredSizeOverPlatformLimitBeforeWriting() throws Exception {
        when(uploadLimitResolver.maxBytes()).thenReturn(1024L);

        AppException ex = assertThrows(AppException.class, () -> service.ingest(
                new ByteArrayInputStream(new byte[2048]), "src.zip", 1L, null, 2048L));

        assertEquals(ErrorCode.PAYLOAD_TOO_LARGE, ex.getErrorCode());
        assertEquals(0, countStoredFiles(), "超限的包不应落盘");
    }

    @Test
    void abortsAndCleansUpWhenStreamExceedsPlatformLimitMidway() throws Exception {
        when(uploadLimitResolver.maxBytes()).thenReturn(1024L);

        // URL 导入口径：声明大小未知（-1），只能靠拷贝循环里的实际字节数熔断
        AppException ex = assertThrows(AppException.class, () -> service.ingest(
                new ByteArrayInputStream(new byte[4096]), "src.zip", 1L, null, -1L));

        assertEquals(ErrorCode.PAYLOAD_TOO_LARGE, ex.getErrorCode());
        assertEquals(0, countStoredFiles(), "半成品应被清理");
    }

    private long countStoredFiles() throws Exception {
        try (java.util.stream.Stream<Path> files = Files.list(uploadsDir)) {
            return files.count();
        }
    }

    private long countFilesWithSuffix(String suffix) throws Exception {
        try (java.util.stream.Stream<Path> files = Files.list(uploadsDir)) {
            return files.filter(p -> p.getFileName().toString().endsWith(suffix)).count();
        }
    }

    private static byte[] zipBytes(String name, String content) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(buffer)) {
            zos.putNextEntry(new ZipEntry(name));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
        }
        return buffer.toByteArray();
    }

    private static byte[] tarGzBytes(String name, String content) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (TarArchiveOutputStream tar =
                     new TarArchiveOutputStream(new GzipCompressorOutputStream(buffer))) {
            byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
            TarArchiveEntry entry = new TarArchiveEntry(name);
            entry.setSize(bytes.length);
            tar.putArchiveEntry(entry);
            tar.write(bytes);
            tar.closeArchiveEntry();
        }
        return buffer.toByteArray();
    }
}
