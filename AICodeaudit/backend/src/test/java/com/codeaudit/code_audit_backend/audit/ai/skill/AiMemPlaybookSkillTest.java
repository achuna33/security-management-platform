package com.codeaudit.code_audit_backend.audit.ai.skill;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiMemPlaybookSkillTest {

    @Test
    void builtinPlaybookSkillParses() throws Exception {
        ClassPathResource resource = new ClassPathResource("skills/ai-mem-playbook.yml");
        try (InputStream in = resource.getInputStream();
             Scanner scanner = new Scanner(in, StandardCharsets.UTF_8.name()).useDelimiter("\\A")) {
            SkillManifest manifest = SkillManifestParser.parse(scanner.next(), "ai-mem-playbook.yml");
            assertEquals("ai-mem-playbook", manifest.getId());
            assertTrue(manifest.hasPromptSection());
            assertTrue(manifest.getPromptSection().contains("权限"));
            assertTrue(manifest.getTriggers().matches("java", "SQL_INJECTION", "INTERNAL"));
        }
    }
}
