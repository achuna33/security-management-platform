package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class EngineCancelProgressReporterTest {

    @Test
    void checkCancelledThrowsAfterRegistryCancel() {
        AnalysisCancellationRegistry registry = new AnalysisCancellationRegistry();
        registry.begin("run-1");
        ScanProgressReporter delegate = mock(ScanProgressReporter.class);
        EngineCancelProgressReporter reporter = new EngineCancelProgressReporter(delegate, "run-1", registry);

        registry.cancel("run-1");
        assertThrows(ScanCancelledException.class, reporter::checkCancelled);
        verify(delegate, never()).checkCancelled();
    }

    @Test
    void updateDelegatesWhenNotCancelled() {
        AnalysisCancellationRegistry registry = new AnalysisCancellationRegistry();
        registry.begin("run-2");
        ScanProgressReporter delegate = mock(ScanProgressReporter.class);
        EngineCancelProgressReporter reporter = new EngineCancelProgressReporter(delegate, "run-2", registry);

        reporter.update(50, ScanStage.SAST_SCAN, "ok");
        verify(delegate).update(50, ScanStage.SAST_SCAN, "ok");
    }
}
