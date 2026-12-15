package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.GitConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.GitSourceService;
import com.codeaudit.code_audit_backend.service.UploadStorageCleanupService;
import com.codeaudit.code_audit_backend.service.UploadedDependencyPackageService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 本地上传项目的配置保存：请求里的 fileUuid 是「本次要绑定的制品」，
 * 但页面或脚本拿着一份过期的配置回写时，它带的是更早的制品——不能悄悄把项目绑回去。
 * 判定依据是制品登记表：file_info 每个项目只有一行、换制品时复用，始终指向该项目最近一次上传（或加工出）的制品。
 * 项目当前绑定的就是最近上传的那个、请求带来的却是别的制品，即视为过期，保留当前绑定。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ProjectConfigStaleArtifactTest {

    private static final Long PROJECT_ID = 42L;

    @Mock
    private ProjectConfigRepository projectConfigRepository;
    @Mock
    private GitConfigRepository gitConfigRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private GitSourceService gitSourceService;
    @Mock
    private UploadedDependencyPackageService uploadedDependencyPackageService;
    @Mock
    private UploadStorageCleanupService uploadStorageCleanupService;
    @Mock
    private FindingMergeService findingMergeService;
    @Mock
    private ObjectProvider<FindingMergeService> findingMergeServiceProvider;
    @Mock
    private FileInfoService fileInfoService;

    /** 按构造器参数类型注入：构造器的参数表跟着配置保存支持的源类型变，这里不逐个点名。 */
    @InjectMocks
    private ProjectConfigServiceImpl service;

    @BeforeEach
    void setUp() {
        // 制品登记表是可选装配的字段，构造器注入带不进来
        ReflectionTestUtils.setField(service, "fileInfoService", fileInfoService);
    }

    @Test
    void requestCarryingAnOlderUploadKeepsTheBoundOne() {
        // 别处换了制品：当前绑定与登记表都是 new-package，过期页带来的还是 old-package
        ProjectConfig existing = existingBoundTo("new-package.zip");
        latestUpload("new-package");

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("old-package.zip"));

        assertEquals("new-package.zip", result.getFileUuid());
        verify(uploadedDependencyPackageService).ensureProcessed(PROJECT_ID, "new-package.zip", false);
        verify(uploadedDependencyPackageService, never()).ensureProcessed(eq(PROJECT_ID), eq("old-package.zip"), anyBoolean());
        assertEquals("new-package.zip", existing.getFileUuid());
        String warning = result.getSourceSyncWarning();
        assertTrue(warning != null && warning.contains("old-package.zip") && warning.contains("new-package"),
                "应提示保留了当前制品，实际：" + warning);
    }

    @Test
    void newlyUploadedPackageStillReplacesTheBoundOne() {
        existingBoundTo("old-package.zip");
        latestUpload("new-package");

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("new-package.zip"));

        assertEquals("new-package.zip", result.getFileUuid());
        assertNull(result.getSourceSyncWarning());
    }

    @Test
    void artifactNeverUploadedForThisProjectKeepsTheBoundOne() {
        // 加工品被清理 / 名称根本没上传过：同样不是最近上传的那个
        existingBoundTo("new-package.zip");
        latestUpload("new-package");

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("00000000-0000-0000-0000-000000000000.zip"));

        assertEquals("new-package.zip", result.getFileUuid());
        assertTrue(result.getSourceSyncWarning() != null && result.getSourceSyncWarning().contains("00000000-0000-0000-0000-000000000000.zip"),
                "实际：" + result.getSourceSyncWarning());
    }

    @Test
    void samePackageAsBoundIsNotTreatedAsStale() {
        // 登记表存 uuid 不带扩展名，配置里带：是同一个制品
        existingBoundTo("same-package.zip");
        latestUpload("same-package");

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("same-package.zip"));

        assertEquals("same-package.zip", result.getFileUuid());
        assertNull(result.getSourceSyncWarning());
    }

    @Test
    void withoutRegistryRowTheRequestIsFollowed() {
        existingBoundTo("new-package.zip");
        when(fileInfoService.getFileInfoByProjectId(PROJECT_ID)).thenReturn(Optional.empty());

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("old-package.zip"));

        assertEquals("old-package.zip", result.getFileUuid());
        assertNull(result.getSourceSyncWarning());
    }

    @Test
    void registryPointingElsewhereIsNotSecondGuessed() {
        // 上传过新包但没保存（当前绑定不是最近上传的）：判不了是不是过期页，照旧按请求处理
        existingBoundTo("new-package.zip");
        latestUpload("unsaved-package");

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("old-package.zip"));

        assertEquals("old-package.zip", result.getFileUuid());
        assertNull(result.getSourceSyncWarning());
    }

    @Test
    void registryLookupFailureDoesNotBlockTheSave() {
        existingBoundTo("new-package.zip");
        when(fileInfoService.getFileInfoByProjectId(PROJECT_ID)).thenThrow(new IllegalStateException("registry down"));

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("old-package.zip"));

        assertEquals("old-package.zip", result.getFileUuid());
        assertNull(result.getSourceSyncWarning());
    }

    @Test
    void withoutRegistryWiringTheRequestIsFollowed() {
        // 没有装配制品登记表：判断不了新旧，照请求处理
        ReflectionTestUtils.setField(service, "fileInfoService", null);
        existingBoundTo("new-package.zip");

        ProjectConfigDTO result = service.createOrUpdateProjectConfig(requestWith("old-package.zip"));

        assertEquals("old-package.zip", result.getFileUuid());
        assertNull(result.getSourceSyncWarning());
    }

    private ProjectConfig existingBoundTo(String fileUuid) {
        ProjectConfig existing = new ProjectConfig();
        existing.setId(5L);
        existing.setProjectId(PROJECT_ID);
        existing.setProjectName("demo");
        existing.setSystemId(7L);
        existing.setLanguage("java源码");
        existing.setEngine("内置引擎");
        existing.setDetectionMethod("本地上传");
        existing.setFileUuid(fileUuid);
        when(projectConfigRepository.findByProjectId(PROJECT_ID)).thenReturn(existing);
        when(projectConfigRepository.save(any(ProjectConfig.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        Project project = new Project();
        project.setId(PROJECT_ID);
        when(projectRepository.findById(PROJECT_ID)).thenReturn(Optional.of(project));
        when(projectRepository.save(any(Project.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(uploadedDependencyPackageService.ensureProcessed(eq(PROJECT_ID), anyString(), anyBoolean()))
                .thenAnswer(invocation -> new UploadedDependencyPackageService.ProcessOutcome(
                        invocation.getArgument(1), null));
        return existing;
    }

    /** 登记表（每个项目一行）指向的制品；登记的 uuid 不带扩展名。 */
    private void latestUpload(String fileUuid) {
        FileInfo info = new FileInfo();
        info.setProjectId(PROJECT_ID);
        info.setFileUuid(fileUuid);
        when(fileInfoService.getFileInfoByProjectId(PROJECT_ID)).thenReturn(Optional.of(info));
    }

    private ProjectConfigDTO requestWith(String fileUuid) {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setProjectId(PROJECT_ID);
        config.setProjectName("demo");
        config.setSystemId(7L);
        config.setVersion("v1");
        config.setLanguage("java源码");
        config.setEngine("内置引擎");
        config.setSecurityLevel(1);
        config.setSendEmail("否");
        config.setDetectionMethod("本地上传");
        config.setDefaultScanMode("incremental");
        config.setFileUuid(fileUuid);
        return config;
    }
}
