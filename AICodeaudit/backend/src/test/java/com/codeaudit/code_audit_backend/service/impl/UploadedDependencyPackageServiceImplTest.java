package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.common.artifact.LocalArtifactStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * 上传包依赖拉取：解压→桩拉取器→重打包（marker 进 zip）→复用→关开关还原源包。
 */
@ExtendWith(MockitoExtension.class)
class UploadedDependencyPackageServiceImplTest {

    /** 桩拉取器：在工程目录写入 node_modules/marker.txt 模拟依赖下载。 */
    private static final class StubPuller implements DependencyPuller {
        @Override
        public String ecosystem() {
            return "stub";
        }

        @Override
        public boolean applies(Path sourceDir) {
            return Files.isRegularFile(sourceDir.resolve("package.json"));
        }

        @Override
        public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> pull(Path sourceDir, Path cacheRoot) {
            try {
                Files.createDirectories(sourceDir.resolve("node_modules"));
                Files.write(sourceDir.resolve("node_modules").resolve("marker.txt"),
                        "stub".getBytes(StandardCharsets.UTF_8));
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
            return java.util.Collections.emptyList();
        }
    }

    @Mock
    private FileInfoService fileInfoService;

    private final AtomicReference<FileInfo> stored = new AtomicReference<FileInfo>();

    @BeforeEach
    void setUp() {
        lenient().when(fileInfoService.getFileInfoByProjectId(7L))
                .thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        lenient().when(fileInfoService.saveFileInfo(any(FileInfo.class))).thenAnswer(invocation -> {
            FileInfo saved = invocation.getArgument(0);
            stored.set(saved);
            return saved;
        });
    }

    private UploadedDependencyPackageServiceImpl newService(Path uploadRoot) {
        UploadedDependencyPackageServiceImpl service = new UploadedDependencyPackageServiceImpl(
                fileInfoService,
                new LocalArtifactStore(uploadRoot),
                new MultiEcosystemDependencyFetcher(
                        java.util.Collections.singletonList((DependencyPuller) new StubPuller())));
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadRoot.toString());
        ReflectionTestUtils.setField(service, "maxSourceSizeMb", 64L);
        ReflectionTestUtils.setField(service, "maxZipSizeMb", 64L);
        return service;
    }

    private String writeSourceZip(Path uploadRoot) throws Exception {
        String filename = "11111111-1111-1111-1111-111111111111.zip";
        try (ZipOutputStream zip = new ZipOutputStream(
                Files.newOutputStream(uploadRoot.resolve(filename)))) {
            zip.putNextEntry(new ZipEntry("package.json"));
            zip.write("{}".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("src/index.js"));
            zip.write("console.log(1);".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        return filename;
    }

    @Test
    void processesUploadThenReusesThenRestores(@TempDir Path tempDir) throws Exception {
        Path uploadRoot = tempDir.resolve("uploads");
        Files.createDirectories(uploadRoot);
        UploadedDependencyPackageServiceImpl service = newService(uploadRoot);
        String sourceFile = writeSourceZip(uploadRoot);

        // 1) 开关开启：重打包，依赖 marker 进入制品
        String processed = service.ensureProcessed(7L, sourceFile, true).getPackageFilename();
        assertNotEquals(sourceFile, processed);
        assertTrue(processed.endsWith(".zip"));
        assertEquals("stub", readZipEntry(uploadRoot.resolve(processed), "node_modules/marker.txt"));
        assertEquals("{}", readZipEntry(uploadRoot.resolve(processed), "package.json"));
        verify(fileInfoService, times(1)).saveFileInfo(any(FileInfo.class));
        assertTrue(stored.get().getOriginalFilename().endsWith("-deps.zip"));

        // 2) 前端回显把加工品传回 + 开关仍开：源包未变 → 复用
        assertEquals(processed, service.ensureProcessed(7L, processed, true).getPackageFilename());
        verify(fileInfoService, times(1)).saveFileInfo(any(FileInfo.class));

        // 3) 开关关闭：还原源包，FileInfo 回指源包
        String restored = service.ensureProcessed(7L, processed, false).getPackageFilename();
        assertEquals(sourceFile, restored);
        verify(fileInfoService, times(2)).saveFileInfo(any(FileInfo.class));
        assertFalse(Files.exists(uploadRoot.resolve(processed)));
        assertTrue(Files.isRegularFile(uploadRoot.resolve(sourceFile)));

        // 4) 再次开启：重新处理
        String processedAgain = service.ensureProcessed(7L, sourceFile, true).getPackageFilename();
        assertNotEquals(sourceFile, processedAgain);
        assertTrue(Files.isRegularFile(uploadRoot.resolve(processedAgain)));
    }

    @Test
    void nonZipArtifactsPassThrough(@TempDir Path tempDir) {
        UploadedDependencyPackageServiceImpl service = newService(tempDir);
        assertEquals("abc-123.jar", service.ensureProcessed(7L, "abc-123.jar", true).getPackageFilename());
        // projectId 缺失：无法定位缓存，原样返回由调用方兜底
        assertEquals("x.zip", service.ensureProcessed(null, "x.zip", true).getPackageFilename());
    }

    private static String readZipEntry(Path zipPath, String expectedEntry) throws Exception {
        try (ZipInputStream input = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                if (expectedEntry.equals(entry.getName())) {
                    java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
                    byte[] chunk = new byte[1024];
                    int read;
                    while ((read = input.read(chunk)) != -1) {
                        buffer.write(chunk, 0, read);
                    }
                    return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
                }
            }
        }
        throw new AssertionError("Missing zip entry: " + expectedEntry);
    }
}
