package com.codeaudit.code_audit_backend.engine;

public interface EngineHealthProbe {

    /**
     * Returns true when advertisedUrl/healthz responds 2xx within the timeout.
     * A miss must not throw; the sweeper then marks OFFLINE.
     */
    boolean isReachable(String advertisedUrl);
}
