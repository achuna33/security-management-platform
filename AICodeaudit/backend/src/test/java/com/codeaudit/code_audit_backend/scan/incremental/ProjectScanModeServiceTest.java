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
}
