package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 门禁：Dify 补码 HTTP 必须可无 JWT 调用（鉴权在 Controller audit_token + 开关）。
 */
class SecurityConfigSupplementPermitTest {

    @Test
    void supplementMethodsPostIsPermitAll() throws Exception {
        Path src = Paths.get("src/main/java/com/codeaudit/code_audit_backend/config/SecurityConfig.java");
        String text = new String(Files.readAllBytes(src), StandardCharsets.UTF_8);
        assertTrue(text.contains("\"/api/ai-audit/supplement-methods\""));
        assertTrue(text.contains("HttpMethod.POST, \"/api/ai-audit/supplement-methods\""));
        int pathIdx = text.indexOf("\"/api/ai-audit/supplement-methods\"");
        int permitIdx = text.indexOf(".permitAll()", pathIdx);
        assertTrue(permitIdx > pathIdx && permitIdx - pathIdx < 80,
                "POST /api/ai-audit/supplement-methods must be followed by permitAll()");
    }
}
