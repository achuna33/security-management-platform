package com.codeaudit.code_audit_backend.audit.ai.skill;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SkillManifestParserTest {

    @Test
    void parseFullManifestWithDefaults() {
        String yaml = String.join("\n",
                "id: demo-skill",
                "name: 示例技能",
                "tier: TOOL",
                "enabledByDefault: false",
                "order: 30",
                "triggers:",
                "  languages: [java]",
                "  defectTypes: [\"SQL注入\"]",
                "promptSection: |",
                "  规则一",
                "tools:",
                "  - name: fetch_methods",
                "    description: 取回方法源码",
                "    endpoint: /api/ai-audit/skill-tools/demo-skill/fetch_methods");
        SkillManifest manifest = SkillManifestParser.parse(yaml, "demo.yml");

        assertEquals("demo-skill", manifest.getId());
        assertEquals("示例技能", manifest.getName());
        assertEquals(SkillTier.TOOL, manifest.getTier());
        assertFalse(manifest.isEnabledByDefault());
        assertEquals(30, manifest.getOrder());
        assertEquals(Collections.singletonList("java"), manifest.getTriggers().getLanguages());
        assertEquals(Arrays.asList("SQL注入"), manifest.getTriggers().getDefectTypes());
        assertTrue(manifest.getPromptSection().contains("规则一"));
        assertEquals(1, manifest.getTools().size());
        assertEquals("fetch_methods", manifest.getTools().get(0).getName());
    }

    @Test
    void defaultsAppliedWhenOptionalFieldsMissing() {
        String yaml = String.join("\n",
                "id: minimal",
                "promptSection: 规则");
        SkillManifest manifest = SkillManifestParser.parse(yaml, "minimal.yml");

        assertEquals("minimal", manifest.getName());
        assertEquals(SkillTier.PROMPT, manifest.getTier());
        assertTrue(manifest.isEnabledByDefault());
        assertEquals("1.0.0", manifest.getVersion());
        assertTrue(manifest.getTriggers().getLanguages().isEmpty());
        assertFalse(manifest.hasTools());
    }

    @Test
    void missingIdFailsFast() {
        assertThrows(IllegalArgumentException.class,
                () -> SkillManifestParser.parse("name: x\npromptSection: r", "bad.yml"));
    }

    @Test
    void skillIdMustBeOneSafePathSegment() {
        for (String id : Arrays.asList("../escape", "nested/id", ".", "..", "/absolute")) {
            String yaml = "id: " + id + "\npromptSection: r";
            assertThrows(IllegalArgumentException.class,
                    () -> SkillManifestParser.parse(yaml, "unsafe.yml"), id);
        }
    }

    @Test
    void promptSkillWithoutPromptSectionFailsFast() {
        assertThrows(IllegalArgumentException.class,
                () -> SkillManifestParser.parse("id: x\ntier: PROMPT", "bad.yml"));
    }

    @Test
    void invalidTierFailsFast() {
        assertThrows(IllegalArgumentException.class,
                () -> SkillManifestParser.parse("id: x\ntier: WRONG\npromptSection: r", "bad.yml"));
    }

    @Test
    void toolWithoutNameFailsFast() {
        String yaml = String.join("\n",
                "id: x",
                "tier: TOOL",
                "promptSection: r",
                "tools:",
                "  - description: 无名工具");
        assertThrows(IllegalArgumentException.class,
                () -> SkillManifestParser.parse(yaml, "bad.yml"));
    }

    @Test
    void builtinSkillPackOnClasspathParses() {
        BuiltinSkillLoader loader = new BuiltinSkillLoader();
        assertFalse(loader.load().isEmpty(), "classpath skills/*.yml 应至少加载一个内置技能");
        for (SkillManifest manifest : loader.load()) {
            assertTrue(manifest.hasPromptSection(), manifest.getId() + " 必须带 promptSection");
        }
    }
}
