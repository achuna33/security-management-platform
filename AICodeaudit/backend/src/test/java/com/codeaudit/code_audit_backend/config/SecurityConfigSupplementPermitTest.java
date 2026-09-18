package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * 门禁：Dify HTTP 补码口已拆除，不得再对 supplement-methods permitAll。
 */
class SecurityConfigSupplementPermitTest {

    @Test
    void supplementMethodsPostIsNotPermitAll() throws Exception {
        Path src = Paths.get("src/main/java/com/codeaudit/code_audit_backend/config/SecurityConfig.java");
        String text = new String(Files.readAllBytes(src), StandardCharsets.UTF_8);
        assertFalse(text.contains("\"/api/ai-audit/supplement-methods\""),
                "POST /api/ai-audit/supplement-methods must not be permitAll after Dify HTTP 拆除");
    }
}
