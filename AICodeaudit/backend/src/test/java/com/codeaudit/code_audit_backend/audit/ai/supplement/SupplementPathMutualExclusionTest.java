package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * HTTP 补码口已关闭：不再签发 audit_token；点名补码走 native-inner-supplement。
 */
class SupplementPathMutualExclusionTest {

    @Test
    void defaultPropertiesEnableNativeInnerSupplement() throws Exception {
        Path props = Paths.get("src/main/resources/application.properties");
        String text = new String(Files.readAllBytes(props), StandardCharsets.UTF_8);
        assertTrue(text.contains("ai.audit.native-inner-supplement=true"));
        assertFalse(text.contains("ai.audit.supplement-in-dify="));
    }

    @Test
    void registerSupplementSessionNeverIssuesHttpToken() {
        AuditSupplementTokenService tokenService = new AuditSupplementTokenService();
        ReflectionTestUtils.setField(tokenService, "ttlSeconds", 1800L);
        ReflectionTestUtils.setField(tokenService, "secret", "mutex-secret");
        AuditSupplementRuntimeStore store = new AuditSupplementRuntimeStore(tokenService);

        HitDefectAuditOrchestrator orchestrator = new HitDefectAuditOrchestrator(
                null, null, null, null, null, null, null, null, null, null, store, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null);
        Map<String, Object> inputs = new HashMap<>();

        AuditSupplementSession session = ReflectionTestUtils.invokeMethod(orchestrator,
                "registerSupplementSessionIfNeeded",
                1L, 2L, 3L, null, CallChainAuditContext.builder().defectId(2L).build(), null, inputs);

        assertNull(session);
        assertFalse(inputs.containsKey("audit_token"));
    }
}
