package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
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
    void checkCancelledThrowsWhenTaskRequestedCancel() {
        AuditTaskServiceImpl auditTaskService = mock(AuditTaskServiceImpl.class);
        when(auditTaskService.isCancelRequested(12L)).thenReturn(true);
        DbScanProgressReporter reporter = new DbScanProgressReporter(12L, auditTaskService);

        assertThrows(ScanCancelledException.class, reporter::checkCancelled);
    }
}
