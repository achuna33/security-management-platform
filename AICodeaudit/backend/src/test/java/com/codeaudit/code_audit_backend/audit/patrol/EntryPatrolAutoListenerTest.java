package com.codeaudit.code_audit_backend.audit.patrol;

import java.util.Collections;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 扫描成功 → 自动入口巡检监听器单测：三态闸门（NULL 继承 aiAuditEnabled /
 * 显式 TRUE/FALSE 尊重）、全局旁路、前置扫描跳过、批次防重、入口清单空的行为契约。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolAutoListenerTest {

    @Mock
    private EntryPatrolJobService entryPatrolJobService;
    @Mock
    private EntryPatrolJobRepository entryPatrolJobRepository;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private EntryInventoryService entryInventoryService;

    private EntryPatrolAutoListener listener;

    @BeforeEach
    void setUp() {
        listener = new EntryPatrolAutoListener(
                entryPatrolJobService, entryPatrolJobRepository,
                projectConfigService, entryInventoryService);
        ReflectionTestUtils.setField(listener, "autoStartPatrolAfterScan", true);
    }

    private ScanTaskSucceededEvent event() {
        return new ScanTaskSucceededEvent(this, 323L, 68L);
    }

    private ProjectConfigDTO config(Boolean patrolFlag, Boolean aiAuditEnabled) {
        ProjectConfigDTO dto = new ProjectConfigDTO();
        dto.setProjectId(68L);
        dto.setAiAuditEntryPatrolEnabled(patrolFlag);
        dto.setAiAuditEnabled(aiAuditEnabled);
        return dto;
    }

    private void readyToDispatch(ProjectConfigDTO config) {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config);
        when(entryPatrolJobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(68L))
                .thenReturn(Collections.emptyList());
        when(entryInventoryService.loadEntries(68L))
                .thenReturn(Collections.singletonList(new EntryRecord()));
    }

    @Test
    void 未配置巡检开关_NULL继承已开启的AI审计_自动发起巡检() {
        // V5 迁移后的核心场景：patrolFlag=NULL（系统默认）+ aiAuditEnabled=true → 继承放行
        readyToDispatch(config(null, Boolean.TRUE));
        when(entryPatrolJobService.createAndStartOrAttach(eq(68L), any(), any(), any()))
                .thenReturn(new EntryPatrolJobService.PatrolJobStartResult(8801L, null));

        listener.onScanTaskSucceeded(event());

        verify(entryPatrolJobService).createAndStartOrAttach(eq(68L), any(), any(), any());
    }

    @Test
    void 显式TRUE_即使AI审计关闭也发起巡检() {
        readyToDispatch(config(Boolean.TRUE, Boolean.FALSE));
        when(entryPatrolJobService.createAndStartOrAttach(eq(68L), any(), any(), any()))
                .thenReturn(new EntryPatrolJobService.PatrolJobStartResult(8802L, null));

        listener.onScanTaskSucceeded(event());

        verify(entryPatrolJobService).createAndStartOrAttach(eq(68L), any(), any(), any());
    }

    @Test
    void 显式FALSE_不发起巡检() {
        when(projectConfigService.getProjectConfigByProjectId(68L))
                .thenReturn(config(Boolean.FALSE, Boolean.TRUE));

        listener.onScanTaskSucceeded(event());

        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void NULL继承但AI审计未开启_不发起巡检() {
        when(projectConfigService.getProjectConfigByProjectId(68L))
                .thenReturn(config(null, Boolean.FALSE));

        listener.onScanTaskSucceeded(event());

        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void 项目配置缺失_不发起巡检() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(null);

        listener.onScanTaskSucceeded(event());

        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void 已有进行中巡检批次_不叠加派发() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(null, Boolean.TRUE));
        EntryPatrolJob running = new EntryPatrolJob();
        running.setStatus(EntryPatrolJob.JobStatus.running);
        when(entryPatrolJobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(68L))
                .thenReturn(Collections.singletonList(running));

        listener.onScanTaskSucceeded(event());

        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void 入口清单为空_跳过自动巡检() {
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config(null, Boolean.TRUE));
        when(entryPatrolJobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(68L))
                .thenReturn(Collections.emptyList());
        when(entryInventoryService.loadEntries(68L)).thenReturn(Collections.emptyList());

        listener.onScanTaskSucceeded(event());

        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void shadowModeDoesNotLetEmptyLegacyRowsSuppressFrozenSourceInvestigation() {
        v2DispatchWithoutLegacyInventory("SHADOW_V2");
    }

    @Test
    void enforceModeDoesNotLetEmptyLegacyRowsSuppressFrozenSourceInvestigation() {
        v2DispatchWithoutLegacyInventory("ENFORCE_V2");
    }

    private void v2DispatchWithoutLegacyInventory(String mode) {
        ProjectConfigDTO configuration = config(null, Boolean.TRUE); configuration.setAiAuditContractMode(mode);
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(configuration);
        when(entryPatrolJobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(68L)).thenReturn(Collections.emptyList());
        when(entryPatrolJobService.createAndStartOrAttach(eq(68L), any(), any(), any()))
                .thenReturn(new EntryPatrolJobService.PatrolJobStartResult(8803L, null));
        listener.onScanTaskSucceeded(event());
        verify(entryInventoryService, never()).loadEntries(anyLong());
        verify(entryPatrolJobService).createAndStartOrAttach(eq(68L), any(), any(), any());
    }

    @Test
    void invalidModeDoesNotFallBackToLegacyDispatch() {
        ProjectConfigDTO configuration = config(null, Boolean.TRUE); configuration.setAiAuditContractMode("UNSUPPORTED");
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(configuration);
        when(entryPatrolJobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(68L)).thenReturn(Collections.emptyList());
        assertDoesNotThrow(() -> listener.onScanTaskSucceeded(event()));
        verify(entryInventoryService, never()).loadEntries(anyLong());
        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void missingReadyOrBudgetCreationFailureDoesNotReadOrFallBackToLegacy() {
        ProjectConfigDTO configuration = config(null, Boolean.TRUE); configuration.setAiAuditContractMode("SHADOW_V2");
        when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(configuration);
        when(entryPatrolJobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(68L)).thenReturn(Collections.emptyList());
        when(entryPatrolJobService.createAndStartOrAttach(eq(68L), any(), any(), any())).thenThrow(new IllegalStateException("READY_SNAPSHOT_REQUIRED"));
        assertDoesNotThrow(() -> listener.onScanTaskSucceeded(event()));
        verify(entryInventoryService, never()).loadEntries(anyLong());
        verify(entryPatrolJobService).createAndStartOrAttach(eq(68L), any(), any(), any());
    }

    @Test
    void 全局旁路开关关闭_零查询不派发() {
        ReflectionTestUtils.setField(listener, "autoStartPatrolAfterScan", false);

        listener.onScanTaskSucceeded(event());

        verify(projectConfigService, never()).getProjectConfigByProjectId(anyLong());
        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void 前置扫描成功_巡检由发起方显式创建_不自动派发() {
        // AI 审计工作台「发起批量审计」的前置扫描：发起方会在扫描成功后显式创建巡检批次，
        // 这里再派发就是同一动作派发两遍——闸门在全局开关之后、任何查询之前
        listener.onScanTaskSucceeded(new ScanTaskSucceededEvent(this, 323L, 68L,
                ScanTaskSucceededEvent.TRIGGER_AI_AUDIT_PRESCAN));

        verifyNoInteractions(projectConfigService, entryPatrolJobRepository, entryInventoryService);
        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }

    @Test
    void 普通扫描触发源_照常自动发起巡检() {
        // triggerSource 非空但不是前置扫描（如扫描页 web-ui）：不得被前置扫描闸门误伤
        readyToDispatch(config(null, Boolean.TRUE));
        when(entryPatrolJobService.createAndStartOrAttach(eq(68L), any(), any(), any()))
                .thenReturn(new EntryPatrolJobService.PatrolJobStartResult(8804L, null));

        listener.onScanTaskSucceeded(new ScanTaskSucceededEvent(this, 323L, 68L, "web-ui"));

        verify(entryPatrolJobService).createAndStartOrAttach(eq(68L), any(), any(), any());
    }

    @Test
    void 监听器内部异常_不外抛() {
        when(projectConfigService.getProjectConfigByProjectId(68L))
                .thenThrow(new IllegalStateException("db down"));

        assertDoesNotThrow(() -> listener.onScanTaskSucceeded(event()));
        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
    }
}
