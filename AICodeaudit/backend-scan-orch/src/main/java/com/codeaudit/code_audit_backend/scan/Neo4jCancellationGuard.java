package com.codeaudit.code_audit_backend.scan;

/**
 * O-03：当前扫描线程绑定取消探针，Neo4j 读写在每次执行前检查，取消后不再写库。
 */
public final class Neo4jCancellationGuard {

    public interface Probe {
        boolean isCancelled();
    }

    private static final ThreadLocal<Probe> CURRENT = new ThreadLocal<Probe>();

    private Neo4jCancellationGuard() {
    }

    public static void bind(Probe probe) {
        CURRENT.set(probe);
    }

    public static void unbind() {
        CURRENT.remove();
    }

    public static void throwIfCancelled() {
        Probe probe = CURRENT.get();
        if (probe != null && probe.isCancelled()) {
            throw new ScanCancelledException("扫描已取消，停止 Neo4j 访问");
        }
        if (Thread.currentThread().isInterrupted()) {
            throw new ScanCancelledException("扫描线程已中断，停止 Neo4j 访问");
        }
    }
}
