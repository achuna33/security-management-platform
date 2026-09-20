package com.codeaudit.code_audit_backend.audit;

/**
 * Stable sink-page cursor for truncated Neo4j call-chain queries.
 * {@code null} after a complete page means the scan finished; a non-null
 * cursor means the next query should skip already-scanned sinks.
 */
public final class TaintQueryResumeCursor {

    private final int sinkSkip;

    public TaintQueryResumeCursor(int sinkSkip) {
        this.sinkSkip = Math.max(0, sinkSkip);
    }

    public static TaintQueryResumeCursor start() {
        return new TaintQueryResumeCursor(0);
    }

    public int getSinkSkip() {
        return sinkSkip;
    }

    /**
     * @return next cursor when {@code truncated}; {@code null} when this page completed the scan
     */
    public TaintQueryResumeCursor afterScanning(int scannedSinks, boolean truncated) {
        if (!truncated) {
            return null;
        }
        return new TaintQueryResumeCursor(sinkSkip + Math.max(0, scannedSinks));
    }

    public static TaintQueryResumeCursor fromNullable(TaintQueryResumeCursor cursor) {
        return cursor == null ? start() : cursor;
    }
}
