package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import com.codeaudit.common.artifact.LocalArtifactStore;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * CI 制品接入的平台上传上限：与 {@code ArtifactIngestServiceImpl} 同口径——
 * 声明大小超限未写盘即拒；声明大小不可信时按实际字节数在拷贝循环里熔断并清理半成品；均不创建扫描任务。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ScanArtifactIngestServiceUploadLimitTest {

    @TempDir
    Path tmp;

    @Mock
    private FileInfoService fileInfoService;
    @Mock
    private UploadArtifactIntegrityService uploadArtifactIntegrityService;
    @Mock
    private ProjectConfigRepository projectConfigRepository;
    @Mock
    private ScanPipelineService scanPipelineService;
    @Mock
    private ArtifactStoredDualPublisher artifactStoredDualPublisher;
    @Mock
    private UploadLimitResolver uploadLimitResolver;

    private ScanArtifactIngestService service;
    private Path uploadsDir;

    @BeforeEach
    void setUp() throws Exception {
        uploadsDir = tmp.resolve("uploads");
        Files.createDirectories(uploadsDir);
        service = new ScanArtifactIngestService(fileInfoService, uploadArtifactIntegrityService,
                projectConfigRepository, scanPipelineService, artifactStoredDualPublisher,
                new LocalArtifactStore(uploadsDir.toString()), uploadLimitResolver);
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadsDir.toString());

        when(projectConfigRepository.findByProjectId(1L)).thenReturn(new ProjectConfig());
        when(uploadLimitResolver.maxBytes()).thenReturn(1024L);
        when(uploadLimitResolver.limitExceeded(anyLong())).thenAnswer(invocation ->
                new AppException(ErrorCode.PAYLOAD_TOO_LARGE, "代码包超过平台上限", null));
    }

    @Test
    void rejectsFileOverPlatformLimitBeforeWriting() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "src.zip", "application/zip", new byte[2048]);

        AppException ex = assertThrows(AppException.class, () -> ingest(file));

        assertEquals(ErrorCode.PAYLOAD_TOO_LARGE, ex.getErrorCode());
        verifyNoInteractions(scanPipelineService);
        assertEquals(0, countStoredFiles(), "超限的包不应落盘");
    }

    @Test
    void abortsAndCleansUpWhenActualStreamExceedsLimit() throws Exception {
        // 声明大小低于上限、实际内容超限：拷贝循环按实际字节数熔断
        MockMultipartFile lying = new MockMultipartFile("file", "src.zip", "application/zip", new byte[4096]) {
            @Override
            public long getSize() {
                return 10L;
            }
        };

        AppException ex = assertThrows(AppException.class, () -> ingest(lying));

        assertEquals(ErrorCode.PAYLOAD_TOO_LARGE, ex.getErrorCode());
        verifyNoInteractions(scanPipelineService);
        assertEquals(0, countStoredFiles(), "半成品应被清理");
    }

    private void ingest(MockMultipartFile file) throws Exception {
        service.ingest(file, 1L, "rev-1", null, "ci", 60, Boolean.FALSE, null, null, Boolean.FALSE,
                null, null, null, null, null, null, null);
    }

    private long countStoredFiles() throws Exception {
        try (java.util.stream.Stream<Path> files = Files.list(uploadsDir)) {
            return files.count();
        }
    }
}
