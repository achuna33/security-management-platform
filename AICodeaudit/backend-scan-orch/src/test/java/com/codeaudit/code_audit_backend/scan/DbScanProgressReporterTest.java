package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class DbScanProgressReporterTest {

    @Test
    void updateSkipsDuplicateProgressStageAndDetail() {
        AuditTaskServiceImpl auditTaskService = mock(AuditTaskServiceImpl.class);
        DbScanProgressReporter reporter = new DbScanProgressReporter(11L, auditTaskService);

        reporter.update(38, ScanStage.PARSE_CALLGRAPH, "batch 1");
        reporter.update(38, ScanStage.PARSE_CALLGRAPH, "batch 1");
        reporter.update(38, ScanStage.PARSE_CALLGRAPH, "batch 2");
        reporter.update(39, ScanStage.PARSE_CALLGRAPH, "batch 3");

        verify(auditTaskService, times(1))
                .updateTaskProgress(11L, 38, ScanStage.PARSE_CALLGRAPH.name(), "batch 1");
        verify(auditTaskService, times(1))
                .updateTaskProgress(11L, 38, ScanStage.PARSE_CALLGRAPH.name(), "batch 2");
        verify(auditTaskService, times(1))
                .updateTaskProgress(11L, 39, ScanStage.PARSE_CALLGRAPH.name(), "batch 3");
    }

    @Test
    void updateDropsStageRegressionFromConcurrentStageThread() {
        AuditTaskServiceImpl auditTaskService = mock(AuditTaskServiceImpl.class);
        DbScanProgressReporter reporter = new DbScanProgressReporter(21L, auditTaskService);

        // 主流水线推进到组件扫描（81%），并发的 SAST 回写（40%）必须被丢弃，进度不回跳
        reporter.update(40, ScanStage.SAST_SCAN, "sast 40");
        reporter.update(81, ScanStage.COMPONENT_SCAN, "component scan");
        reporter.update(40, ScanStage.SAST_SCAN, "sast late write");
        reporter.update(41, ScanStage.SAST_SCAN, "sast late write 2");

        verify(auditTaskService, times(1)).updateTaskProgress(21L, 40, ScanStage.SAST_SCAN.name(), "sast 40");
        verify(auditTaskService, times(1)).updateTaskProgress(21L, 81, ScanStage.COMPONENT_SCAN.name(), "component scan");
        // SAST 阶段全程只发生首次写入（40%），组件扫描之后的 SAST 回写全部丢弃
        verify(auditTaskService, times(1)).updateTaskProgress(eq(21L), anyInt(), eq(ScanStage.SAST_SCAN.name()), any());
    }

    @Test
    void updateAllowsForwardStageProgression() {
        AuditTaskServiceImpl auditTaskService = mock(AuditTaskServiceImpl.class);
        DbScanProgressReporter reporter = new DbScanProgressReporter(22L, auditTaskService);

        reporter.update(10, ScanStage.PREPARE, null);
        reporter.update(30, ScanStage.PARSE_CALLGRAPH, null);
        reporter.update(60, ScanStage.SAST_SCAN, null);
        reporter.update(90, ScanStage.PERSIST, null);
        reporter.update(100, ScanStage.COMPLETED, null);

        verify(auditTaskService, times(5)).updateTaskProgress(eq(22L), anyInt(), anyString(), any());
    }

    @Test
    void checkCancelledThrowsWhenTaskRequestedCancel() {
        AuditTaskServiceImpl auditTaskService = mock(AuditTaskServiceImpl.class);
        when(auditTaskService.isCancelRequested(12L)).thenReturn(true);
        DbScanProgressReporter reporter = new DbScanProgressReporter(12L, auditTaskService);

        assertThrows(ScanCancelledException.class, reporter::checkCancelled);
    }
}
