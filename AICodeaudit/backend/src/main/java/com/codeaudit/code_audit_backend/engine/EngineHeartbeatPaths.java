package com.codeaudit.code_audit_backend.engine;

/**
 * Heartbeat ingest and monitor query paths. Keep SecurityConfig and the
 * dedicated token filter aligned on these constants.
 */
public final class EngineHeartbeatPaths {

    public static final String INGEST = "/internal/engine-heartbeat";
    public static final String QUERY = "/api/system-monitor/engines";
    public static final String EVENTS = "/api/system-monitor/engines/events";
    public static final String TOKEN_HEADER = "X-Heartbeat-Token";

    private EngineHeartbeatPaths() {
    }

    public static boolean isIngest(String method, String path) {
        return "POST".equalsIgnoreCase(method) && INGEST.equals(path);
    }
}
