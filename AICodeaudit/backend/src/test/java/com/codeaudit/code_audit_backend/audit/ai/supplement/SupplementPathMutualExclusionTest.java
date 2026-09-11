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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P5 互斥：默认关闭时不签发 token、不注入 audit_token；灰度白名单仅指定项目开启。
 */
class SupplementPathMutualExclusionTest {

    @Test
    void defaultPropertiesKeepGlobalSupplementOff() throws Exception {
        Path props = Paths.get("src/main/resources/application.properties");
        String text = new String(Files.readAllBytes(props), StandardCharsets.UTF_8);
        // Phase D 全量切换(2026-09-10):默认 true,全部项目走画布内补码闭环;
        // 回滚语义见 application.properties 注释(改回 false 即回 Java 外循环)
        assertTrue(text.contains("ai.audit.supplement-in-dify=true"));
        // 白名单保持为空(全局 true 时被忽略)
        assertTrue(text.contains("ai.audit.supplement-in-dify-project-ids="));
    }

    @Test
    void globalOffWithoutAllowlist_neverRegistersToken() {
        SupplementInDifyPolicy policy = new SupplementInDifyPolicy();
        policy.setGlobalEnabledForTests(false);
        policy.setProjectIdsRawForTests("");

        AuditSupplementTokenService tokenService = new AuditSupplementTokenService();
        ReflectionTestUtils.setField(tokenService, "ttlSeconds", 1800L);
        ReflectionTestUtils.setField(tokenService, "secret", "mutex-secret");
        AuditSupplementRuntimeStore store = new AuditSupplementRuntimeStore(tokenService);

        HitDefectAuditOrchestrator orchestrator = new HitDefectAuditOrchestrator(
                null, null, null, null, null, null, null, null, null, null, store, policy, null, null, null, null, null, null, null, null, null, null);
        Map<String, Object> inputs = new HashMap<>();

        AuditSupplementSession session = ReflectionTestUtils.invokeMethod(orchestrator,
                "registerSupplementSessionIfNeeded",
                1L, 2L, 3L, null, CallChainAuditContext.builder().defectId(2L).build(), null, inputs);

        assertNull(session);
        assertFalse(inputs.containsKey("audit_token"));
        assertFalse(policy.isEnabled(1L));
    }

    @Test
    void allowlistEnablesOnlyGrayProject_mutualExclusionHoldsForOthers() {
        SupplementInDifyPolicy policy = new SupplementInDifyPolicy();
        policy.setGlobalEnabledForTests(false);
        policy.setProjectIdsRawForTests("100");

        assertTrue(policy.isEnabled(100L));
        assertFalse(policy.isEnabled(101L));
        assertEquals(false, policy.isGloballyEnabled());
    }
}
