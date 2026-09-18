package com.codeaudit.code_audit_backend.engine;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertTrue;

class EngineMonitorSecurityConfigTest {

    @Test
    void securityConfigPermitsHeartbeatAndAuthenticatesMonitorQuery() throws Exception {
        Path path = Paths.get("src/main/java/com/codeaudit/code_audit_backend/config/SecurityConfig.java");
        String src = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        assertTrue(src.contains("EngineHeartbeatPaths.INGEST"),
                "heartbeat ingest must be permitAll via EngineHeartbeatPaths.INGEST");
        assertTrue(src.contains(".anyRequest().authenticated()"),
                "monitor query under /api/ is authenticated by default");
        assertTrue(src.contains("engineHeartbeatTokenFilter"),
                "heartbeat token filter must be in the security chain");
    }
}
