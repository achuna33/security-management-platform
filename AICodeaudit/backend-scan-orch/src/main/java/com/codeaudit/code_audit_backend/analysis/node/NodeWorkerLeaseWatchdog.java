package com.codeaudit.code_audit_backend.analysis.node;

/**
 * M0.5 lease: HTTP run past poll budget is WORKER_LOST, not a silent success.
 */
public final class NodeWorkerLeaseWatchdog {

    private NodeWorkerLeaseWatchdog() {
    }

    public static boolean expired(long submittedAtMillis, long nowMillis, long leaseMillis) {
        if (leaseMillis <= 0) {
            return false;
        }
        return nowMillis - submittedAtMillis > leaseMillis;
    }

    public static String lostReason() {
        return "WORKER_LOST";
    }
}
