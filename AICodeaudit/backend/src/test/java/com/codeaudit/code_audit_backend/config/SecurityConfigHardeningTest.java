package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0 授权面收口锁定（2026-10 专家复审整改）：
 * SecurityConfig 必须在 URL 层对高危前缀设最低角色——任意 Cypher 透传(SUPER_ADMIN)、
 * 规则/系统/仓库写与项目删除(ADMIN+);CI token 端点不得被角色规则误伤。
 */
class SecurityConfigHardeningTest {

    private static final String SOURCE = readConfig();

    private static String readConfig() {
        try {
            return new String(Files.readAllBytes(
                    Paths.get("src/main/java/com/codeaudit/code_audit_backend/config/SecurityConfig.java")),
                    StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void arbitraryCypherPassthroughRequiresSuperAdmin() {
        int idx = SOURCE.indexOf("\"/api/neo4j/execute-query\"");
        assertTrue(idx > 0, "任意 Cypher 透传端点必须出现在 SecurityConfig 收口规则中");
        String window = SOURCE.substring(idx, Math.min(SOURCE.length(), idx + 400));
        assertTrue(window.contains("ROLE_SUPER_ADMIN"),
                "execute-query 必须要求 SUPER_ADMIN");
    }

    @Test
    void ruleAndSystemWritesRequireAdminFloor() {
        for (String path : new String[]{"/api/systems/**", "/api/sast-rules/**",
                "/api/repositories/**", "/api/codeql-rules/**", "/api/component-ignore-rules/**"}) {
            assertTrue(SOURCE.contains("\"" + path + "\""), "收口规则必须覆盖: " + path);
        }
        int idx = SOURCE.indexOf("/api/sast-rules/**");
        String window = SOURCE.substring(idx, idx + 600);
        assertTrue(window.contains("ROLE_ADMIN"), "规则写操作必须要求 ADMIN 及以上");
    }

    @Test
    void projectDestructiveOpsRequireAdminFloor() {
        int idx = SOURCE.indexOf("HttpMethod.DELETE, \"/api/projects/**\"");
        assertTrue(idx > 0, "项目删除必须有 ADMIN 下限");
        String window = SOURCE.substring(idx, idx + 300);
        assertTrue(window.contains("ROLE_ADMIN"));
    }

    @Test
    void ciTokenEndpointsAreNotRoleGated() {
        // CI token 的 authorities 是 scopes(非角色),被角色规则命中即被打死——
        // 收口规则不得包含这些前缀
        for (String ciPath : new String[]{"/api/scan-tasks", "/api/audit-tasks",
                "/api/vulnerabilities/export", "/gate/evaluate", "/gate/policy"}) {
            assertFalse(SOURCE.contains("hasAnyAuthority(\"ROLE_SUPER_ADMIN\", \"ROLE_ADMIN\")")
                            && SOURCE.indexOf(ciPath) > 0
                            && isInsideRoleRule(ciPath),
                    "CI token 端点不得落入角色规则: " + ciPath);
        }
    }

    private static boolean isInsideRoleRule(String path) {
        // 简化判定:路径出现处前后 600 字符内紧邻角色规则即视为命中
        int idx = SOURCE.indexOf(path);
        if (idx < 0) {
            return false;
        }
        String window = SOURCE.substring(Math.max(0, idx - 600), idx + 600);
        return window.contains("ROLE_ADMIN");
    }
}
