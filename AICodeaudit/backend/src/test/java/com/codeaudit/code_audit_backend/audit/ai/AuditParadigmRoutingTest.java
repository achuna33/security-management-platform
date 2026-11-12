package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-A（TODO-213）：范式路由判定单一事实源回归。
 * 语义锚定 AuditPromptBuilder 2026-11-01 内联实现（大写化子串包含）——零漂移即正确。
 */
class AuditParadigmRoutingTest {

    @Test
    void 七类控制缺失型_全部命中() {
        assertTrue(AuditParadigmRouting.isControlParadigm("AUTH_BYPASS"));
        assertTrue(AuditParadigmRouting.isControlParadigm("JWT_AUTH_BYPASS"), "派生类型名包含 AUTH_BYPASS，应命中");
        assertTrue(AuditParadigmRouting.isControlParadigm("IDOR"));
        assertTrue(AuditParadigmRouting.isControlParadigm("BUSINESS_LOGIC"));
        assertTrue(AuditParadigmRouting.isControlParadigm("WEAK_PASSWORD"));
        assertTrue(AuditParadigmRouting.isControlParadigm("SESSION_FIXATION"));
        assertTrue(AuditParadigmRouting.isControlParadigm("SENSITIVE_DATA_EXPOSURE"));
        assertTrue(AuditParadigmRouting.isControlParadigm("INFORMATION_LEAK"));
    }

    @Test
    void 污点型与杂型_不命中() {
        assertFalse(AuditParadigmRouting.isControlParadigm("SQL_INJECTION"));
        assertFalse(AuditParadigmRouting.isControlParadigm("XSS"));
        assertFalse(AuditParadigmRouting.isControlParadigm("PATH_TRAVERSAL"));
        assertFalse(AuditParadigmRouting.isControlParadigm("WEAK_CRYPTOGRAPHIC_HASH"));
        assertFalse(AuditParadigmRouting.isControlParadigm("Deserialization"));
    }

    @Test
    void 大小写不敏感与空值防御() {
        assertTrue(AuditParadigmRouting.isControlParadigm("auth_bypass"));
        assertTrue(AuditParadigmRouting.isControlParadigm("idor"));
        assertFalse(AuditParadigmRouting.isControlParadigm(null));
        assertFalse(AuditParadigmRouting.isControlParadigm(""));
        assertFalse(AuditParadigmRouting.isControlParadigm("   "));
    }

    @Test
    void prompt侧与工具侧判定同源() {
        // 契约锚：AuditPromptBuilder 的范式切换段与工具箱条件装配必须同真同假——
        // 此处以同源方法断言两侧输入空间的一致性（漂移即失败）。
        String[] samples = {"AUTH_BYPASS", "IDOR", "SQL_INJECTION", "JWT_AUTH_BYPASS", "WEAK_PASSWORD"};
        for (String type : samples) {
            boolean promptSide = promptLegacyJudgment(type);
            boolean toolSide = AuditParadigmRouting.isControlParadigm(type);
            assertTrue(promptSide == toolSide, "判定漂移: " + type);
        }
    }

    /** AuditPromptBuilder 2026-11-01 内联实现原样留存（对照锚，防语义漂移）。 */
    private static boolean promptLegacyJudgment(String type) {
        String upperType = type != null ? type.toUpperCase() : "";
        return upperType.contains("AUTH_BYPASS")
                || upperType.contains("IDOR")
                || upperType.contains("BUSINESS_LOGIC")
                || upperType.contains("WEAK_PASSWORD")
                || upperType.contains("SESSION_FIXATION")
                || upperType.contains("SENSITIVE_DATA_EXPOSURE")
                || upperType.contains("INFORMATION_LEAK");
    }

    // ── TODO-222：秘密存在性范式（硬编码凭证族）──

    @Test
    void 硬编码凭证族_全部命中秘密范式() {
        assertTrue(AuditParadigmRouting.isSecretParadigm("HARDCODED_CREDENTIALS"));
        assertTrue(AuditParadigmRouting.isSecretParadigm("HARDCODED_SECRET"), "worker 侧别名（归一前形态）应命中");
        assertTrue(AuditParadigmRouting.isSecretParadigm("HARDCODED_PASSWORD"));
        assertTrue(AuditParadigmRouting.isSecretParadigm("hardcoded_credentials"), "大小写不敏感");
        // type 字段实际形态是「类型码 — 描述」（CallChainCodeExtractor#buildTypeLabel）
        assertTrue(AuditParadigmRouting.isSecretParadigm(
                "HARDCODED_CREDENTIALS — 检测密码、密钥、Token 等凭据以字符串字面量直接赋值的硬编码风险"));
    }

    @Test
    void 非硬编码类型_不命中秘密范式() {
        assertFalse(AuditParadigmRouting.isSecretParadigm("SQL_INJECTION"));
        assertFalse(AuditParadigmRouting.isSecretParadigm("XSS"));
        assertFalse(AuditParadigmRouting.isSecretParadigm("WEAK_CRYPTOGRAPHIC_HASH"));
        assertFalse(AuditParadigmRouting.isSecretParadigm(null));
        assertFalse(AuditParadigmRouting.isSecretParadigm(""));
        assertFalse(AuditParadigmRouting.isSecretParadigm("   "));
    }

    @Test
    void 控制范式与秘密范式互斥() {
        // WEAK_PASSWORD（弱比较/弱哈希/弱随机）归控制范式，不进秘密范式——
        // 两范式清单不重叠，prompt 切换段与工具面装配才不会双命中。
        String[] types = {"AUTH_BYPASS", "IDOR", "BUSINESS_LOGIC", "WEAK_PASSWORD",
                "SESSION_FIXATION", "SENSITIVE_DATA_EXPOSURE", "INFORMATION_LEAK"};
        for (String type : types) {
            assertFalse(AuditParadigmRouting.isSecretParadigm(type), "控制范式类型不应命中秘密范式: " + type);
        }
        String[] secretTypes = {"HARDCODED_CREDENTIALS", "HARDCODED_SECRET", "HARDCODED_PASSWORD"};
        for (String type : secretTypes) {
            assertFalse(AuditParadigmRouting.isControlParadigm(type), "秘密范式类型不应命中控制范式: " + type);
        }
    }
}
