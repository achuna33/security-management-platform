package com.codeaudit.code_audit_backend.analysis.aimem;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class AiMemPlaybookResources {

    private static final int MAX_PLAYBOOK_CHARS = 24000;

    private final AiMemDocumentStore aiMemDocumentStore;

    public String loadPlaybookExcerpt() {
        String playbook = aiMemDocumentStore.readEffectiveClasspath("ai-audit-engine/playbook.md");
        String notes = aiMemDocumentStore.readEffectiveClasspath("ai-audit-engine/engine-notes.md");
        String skill = aiMemDocumentStore.readEffectiveClasspath("ai-audit-engine/skills/security-audit/SKILL.md");
        StringBuilder text = new StringBuilder();
        if (!notes.isEmpty()) {
            text.append(notes).append("\n\n");
        }
        if (!playbook.isEmpty()) {
            text.append(playbook);
        }
        if (text.length() > MAX_PLAYBOOK_CHARS) {
            text.setLength(MAX_PLAYBOOK_CHARS);
            text.append("\n\n[playbook truncated for engine prompt]");
        }
        if (!skill.isEmpty()) {
            String skillExcerpt = skill.length() > 4000 ? skill.substring(0, 4000) : skill;
            text.append("\n\n## Skill adapter excerpt\n").append(skillExcerpt);
        }
        return text.toString();
    }
}
