package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ProjectScanModeServiceTest {

    @Mock
    private ProjectConfigRepository projectConfigRepository;

    @Mock
    private AuditTaskRepository auditTaskRepository;

    @Mock
    private CallGraphRuntimeConfig callGraphRuntimeConfig;

    @InjectMocks
    private ProjectScanModeService projectScanModeService;

    private ProjectConfig config;

    @BeforeEach
    void setUp() {
        config = new ProjectConfig();
        config.setProjectId(1L);
        config.setFirstScanCompleted(false);
    }

    @Test
    void firstScanAlwaysFull() {
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(auditTaskRepository.existsByProjectIdAndStatus(1L, AuditTask.TaskStatus.success)).thenReturn(false);

        assertTrue(projectScanModeService.isFirstScan(1L));
        assertEquals(ScanOptions.MODE_FULL, projectScanModeService.resolveEffectiveScanMode(1L, null));
    }

    @Test
    void projectDefaultOverridesGlobal() {
        config.setFirstScanCompleted(true);
        config.setDefaultScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(auditTaskRepository.existsByProjectIdAndStatus(1L, AuditTask.TaskStatus.success)).thenReturn(true);
        when(callGraphRuntimeConfig.resolvedDefaultScanMode()).thenReturn(ScanOptions.MODE_FULL);

        assertEquals(ScanOptions.MODE_INCREMENTAL, projectScanModeService.resolveEffectiveScanMode(1L, null));
    }

    @Test
    void explicitRequestOverridesProjectDefault() {
        config.setFirstScanCompleted(true);
        config.setDefaultScanMode(ScanOptions.MODE_INCREMENTAL);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(auditTaskRepository.existsByProjectIdAndStatus(1L, AuditTask.TaskStatus.success)).thenReturn(true);

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_FULL);

        assertEquals(ScanOptions.MODE_FULL, projectScanModeService.resolveEffectiveScanMode(1L, options));
    }

    /**
     * T2-10/TODO-149 增量重扫常态化语义锁定：成功扫过的项目、无任务显式/项目配置时
     * 默认解析为 INCREMENTAL（首扫成功后 onScanSucceeded 亦写入该默认）。
     */
    @Test
    void successfulProjectDefaultsToIncrementalWithoutExplicitConfig() {
        config.setFirstScanCompleted(true);
        config.setDefaultScanMode(null);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(auditTaskRepository.existsByProjectIdAndStatus(1L, AuditTask.TaskStatus.success)).thenReturn(true);
        when(callGraphRuntimeConfig.resolvedDefaultScanMode()).thenReturn(ScanOptions.MODE_FULL);

        assertEquals(ScanOptions.MODE_INCREMENTAL,
                projectScanModeService.resolveEffectiveScanMode(1L, null),
                "常态：已成功项目无显式配置默认增量（全局 FULL 默认不生效）");
    }

    /** 常态化配套：任务显式 incremental 的请求在无项目配置时保持增量。 */
    @Test
    void explicitIncrementalRequestWithoutProjectConfigStaysIncremental() {
        config.setFirstScanCompleted(true);
        config.setDefaultScanMode(null);
        when(projectConfigRepository.findByProjectId(1L)).thenReturn(config);
        when(auditTaskRepository.existsByProjectIdAndStatus(1L, AuditTask.TaskStatus.success)).thenReturn(true);

        ScanOptions options = new ScanOptions();
        options.setScanMode(ScanOptions.MODE_INCREMENTAL);

        assertEquals(ScanOptions.MODE_INCREMENTAL, projectScanModeService.resolveEffectiveScanMode(1L, options));
    }
}
