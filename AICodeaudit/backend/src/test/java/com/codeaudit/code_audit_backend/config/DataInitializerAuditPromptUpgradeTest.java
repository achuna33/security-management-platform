package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 验证 Audit_prompt 自动升级：含严格 JSON 但缺反思/补码优先标记时应升级。
 */
class DataInitializerAuditPromptUpgradeTest {

    @Test
    void shouldUpgrade_whenStrictJsonWithoutReflectionMarker() {
        String oldTemplate = "prefix\n"
                + AuditPromptDefaults.STRICT_JSON_CONTRACT_MARKER + "\n"
                + AuditPromptDefaults.TAINT_TRIAD_MARKER + "\n"
                + "suffix";
        assertTrue(AuditPromptUpgradePolicy.shouldUpgrade(oldTemplate));
    }

    @Test
    void shouldNotUpgrade_whenCurrentDefaultTemplate() {
        assertFalse(AuditPromptUpgradePolicy.shouldUpgrade(AuditPromptDefaults.DEFAULT_TEMPLATE));
    }

    @Test
    void shouldUpgrade_whenReflectionMarkerWithoutClarityPhrase() {
        String oldReflection = AuditPromptDefaults.DEFAULT_TEMPLATE.replace(
                "先问：是否需要更多方法代码", "补码决策");
        assertTrue(AuditPromptUpgradePolicy.shouldUpgrade(oldReflection));
    }

    @Test
    void shouldUpgrade_whenMissingTypeSemanticAlignMarker() {
        String withoutTypeAlign = AuditPromptDefaults.DEFAULT_TEMPLATE
                .replace(AuditPromptDefaults.TYPE_SEMANTIC_ALIGN_MARKER, "### 1.4 REMOVED")
                .replace(AuditPromptDefaults.TYPE_SEMANTIC_ALIGN_PHRASE, "REMOVED_PHRASE");
        assertTrue(AuditPromptUpgradePolicy.shouldUpgrade(withoutTypeAlign));
    }

    @Test
    void shouldUpgrade_whenMissingExploitationGuideMarker() {
        String withoutExploitGuide = AuditPromptDefaults.DEFAULT_TEMPLATE
                .replace(AuditPromptDefaults.EXPLOITATION_GUIDE_MARKER, "### 1.5 REMOVED");
        assertTrue(AuditPromptUpgradePolicy.shouldUpgrade(withoutExploitGuide));
    }

    @Test
    void defaultTemplateContainsExploitationGuideRules() {
        String template = AuditPromptDefaults.DEFAULT_TEMPLATE;
        assertTrue(template.contains(AuditPromptDefaults.EXPLOITATION_GUIDE_MARKER));
        assertTrue(template.contains("exploitation_steps"));
        // 2026-11-10 v2 新增 poc_http_request 后严格 JSON 顶层字段为 18 个（存量断言 17 已过期）
        assertTrue(template.contains("只允许下方 18 个 snake_case 字段"));
    }

    @Test
    void defaultTemplateContainsTypeSemanticAlignRules() {
        String template = AuditPromptDefaults.DEFAULT_TEMPLATE;
        assertTrue(template.contains(AuditPromptDefaults.TYPE_SEMANTIC_ALIGN_MARKER));
        assertTrue(template.contains(AuditPromptDefaults.TYPE_SEMANTIC_ALIGN_PHRASE));
        assertTrue(template.contains("操作语义匹配上报类型"));
        assertTrue(template.contains("MultipartFile.transferTo"));
    }

    @Test
    void shouldNotUpgrade_whenCustomTemplateWithEvidenceOnly() {
        String custom = "My custom audit prompt\n"
                + AuditPromptDefaults.EVIDENCE_AWARE_MARKER + "\n"
                + "User written rules without builtin markers";
        assertFalse(AuditPromptUpgradePolicy.shouldUpgrade(custom));
    }
}
