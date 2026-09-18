package com.codeaudit.code_audit_backend.analysis.node;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeWorkerLeaseWatchdogTest {

    @Test
    void expiresAfterLease() {
        assertFalse(NodeWorkerLeaseWatchdog.expired(1000L, 1500L, 1000L));
        assertTrue(NodeWorkerLeaseWatchdog.expired(1000L, 2500L, 1000L));
        assertEquals("WORKER_LOST", NodeWorkerLeaseWatchdog.lostReason());
    }
}
