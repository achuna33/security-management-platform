package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.alibaba.fastjson2.JSONArray;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SkillPromptComposerTest {

    private final SkillPromptComposer composer = new SkillPromptComposer();

    private static ResolvedSkill skill(String id, String tier, String promptSection, boolean withTool) {
        SkillManifest manifest = new SkillManifest();
        manifest.setId(id);
        manifest.setName("技能-" + id);
        manifest.setTier(SkillTier.parse(tier, SkillTier.PROMPT));
        manifest.setPromptSection(promptSection);
        if (withTool) {
            SkillToolDecl tool = new SkillToolDecl();
            tool.setName("fetch_methods");
            tool.setDescription("取回方法源码");
            tool.setEndpoint("/api/ai-audit/skill-tools/" + id + "/fetch_methods");
            manifest.setTools(Collections.singletonList(tool));
        }
        return new ResolvedSkill(manifest, false);
    }

    @Test
    void emptySkillSetProducesEmptySection() {
        assertEquals("", composer.compose(null));
        assertEquals("", composer.compose(Collections.<ResolvedSkill>emptyList()));
    }

    @Test
    void emptySkillSetProducesNullManifestJson() {
        assertNull(composer.buildManifestJson(null));
        assertNull(composer.buildManifestJson(Collections.<ResolvedSkill>emptyList()));
    }

    @Test
    void sectionWrapsEachSkillWithXmlStyleTag() {
        String section = composer.compose(Arrays.asList(
                skill("lang-java-rules", "PROMPT", "Java 规则甲", false),
                skill("code-supplement", "TOOL", "补码使用要点", true)));
        assertTrue(section.startsWith("\n\n## 审计技能（可插拔能力包）"));
        assertTrue(section.contains("<audit_skill id=\"lang-java-rules\" name=\"技能-lang-java-rules\" tier=\"PROMPT\">"));
        assertTrue(section.contains("Java 规则甲"));
        assertTrue(section.contains("tier=\"TOOL\""));
        assertTrue(section.contains("- fetch_methods: 取回方法源码"));
        assertTrue(section.contains("skills_used"));
        assertTrue(section.endsWith("\n"));
    }

    @Test
    void skillsWithoutPromptSectionAreSkippedButStillReportedInManifest() {
        SkillManifest noPrompt = new SkillManifest();
        noPrompt.setId("no-prompt");
        noPrompt.setName("无提示词技能");
        noPrompt.setTier(SkillTier.TOOL);
        ResolvedSkill resolved = new ResolvedSkill(noPrompt, false);
        assertEquals("", composer.compose(Collections.singletonList(resolved)));

        assertNotNull(composer.buildManifestJson(Collections.singletonList(resolved)));
    }

    @Test
    void manifestJsonShapeIsValidAndComplete() {
        String json = composer.buildManifestJson(Arrays.asList(
                skill("a-skill", "PROMPT", "r1", false),
                skill("b-skill", "TOOL", "r2", true)));
        assertNotNull(json);
        JSONArray array = JSONArray.parseArray(json);
        assertEquals(2, array.size());
        assertEquals("a-skill", array.getJSONObject(0).getString("id"));
        assertEquals("PROMPT", array.getJSONObject(0).getString("tier"));
        assertEquals("1.0.0", array.getJSONObject(0).getString("version"));
        assertEquals("b-skill", array.getJSONObject(1).getString("id"));
        assertEquals("fetch_methods",
                array.getJSONObject(1).getJSONArray("tools").getJSONObject(0).getString("name"));
    }

    @Test
    void oversizeSectionTruncatedWithNotice() {
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 2000; i++) {
            big.append("规则行-").append(i).append('\n');
        }
        String section = composer.compose(Collections.singletonList(skill("big", "PROMPT", big.toString(), false)));
        assertTrue(section.length() <= SkillPromptComposer.MAX_SECTION_CHARS + 80,
                "超限技能段应被截断并附提示");
        assertTrue(section.contains("技能段已达长度上限"));
    }
}
