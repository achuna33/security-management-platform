package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.AuditTaskArtifactProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UploadStorageCleanupServiceTest {

    @Mock
    private FileInfoService fileInfoService;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectConfigRepository projectConfigRepository;

    @Test
    void purgeProjectStorageDeletesAllTaskArtifactsInsideUploadRoot(@TempDir Path uploadRoot)
            throws Exception {
        Path first = Files.createFile(uploadRoot.resolve("first.zip"));
        Path second = Files.createFile(uploadRoot.resolve("second.zip"));
        Path gitCache = Files.createDirectories(uploadRoot.resolve(".git-source-cache/7/repo"));
        Files.createFile(gitCache.resolve("cached-source.java"));
        Path outside = Files.createTempFile("outside-artifact", ".zip");

        ProjectConfig config = new ProjectConfig();
        config.setFileUuid("second");
        when(projectConfigRepository.findByProjectId(7L)).thenReturn(config);
        when(fileInfoService.getFileInfoByProjectId(7L)).thenReturn(Optional.<FileInfo>empty());

        AuditTaskArtifactProjection firstTask = mock(AuditTaskArtifactProjection.class);
        when(firstTask.getFileUuid()).thenReturn("first");
        when(firstTask.getFilePath()).thenReturn(first.toString());
        AuditTaskArtifactProjection outsideTask = mock(AuditTaskArtifactProjection.class);
        when(outsideTask.getFilePath()).thenReturn(outside.toString());
        when(auditTaskRepository.findArtifactsByProjectId(7L))
                .thenReturn(Arrays.asList(firstTask, outsideTask));

        UploadStorageCleanupService service = new UploadStorageCleanupService(
                fileInfoService, auditTaskRepository, projectConfigRepository);
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadRoot.toString());

        service.purgeProjectStorage(7L);

        assertFalse(Files.exists(first));
        assertFalse(Files.exists(second));
        assertFalse(Files.exists(uploadRoot.resolve(".git-source-cache/7")));
        verify(fileInfoService).deleteFileInfoByProjectId(7L);
        verify(auditTaskRepository, never()).findByProjectId(7L);
        org.junit.jupiter.api.Assertions.assertTrue(Files.exists(outside));
        Files.deleteIfExists(outside);
    }
}
