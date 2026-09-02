package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ScanResourceGovernorTest {

    @Test
    void acquireRejectsWhenStagePermitsAreExhausted() {
        ScanResourceGovernor governor = new ScanResourceGovernor(
                true, 1L, 1, 1, 1, 1);
        ScanResourceGovernor.ResourcePermit first = governor.acquire(
                ScanResourceGovernor.Stage.CALL_GRAPH, 7L, 11L);
        try {
            assertThrows(
                    ScanResourceBusyException.class,
                    () -> governor.acquire(ScanResourceGovernor.Stage.CALL_GRAPH, 8L, 12L));
        } finally {
            first.close();
        }
    }

    @Test
    void permitReleaseAllowsNextAcquire() {
        ScanResourceGovernor governor = new ScanResourceGovernor(
                true, 1L, 1, 1, 1, 1);

        governor.acquire(ScanResourceGovernor.Stage.SAST, 7L, 11L).close();

        assertDoesNotThrow(() ->
                governor.acquire(ScanResourceGovernor.Stage.SAST, 8L, 12L).close());
    }

    @Test
    void disabledGovernorDoesNotBlock() {
        ScanResourceGovernor governor = new ScanResourceGovernor(
                false, 1L, 1, 1, 1, 1);

        ScanResourceGovernor.ResourcePermit first = governor.acquire(
                ScanResourceGovernor.Stage.COMPONENT, 7L, 11L);
        ScanResourceGovernor.ResourcePermit second = governor.acquire(
                ScanResourceGovernor.Stage.COMPONENT, 8L, 12L);

        first.close();
        second.close();
    }
}
