package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import org.springframework.core.io.ClassPathResource;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

/**
 * Pi 风格技能目录：系统提示只放 name+description，正文按路径 on-demand 读取。
 */
public final class PiSkillCatalog {

    private static final String[][] PACKED = new String[][]{
            {"security-audit", "上传源码/WAR/JAR 的证据化安全审计，输出严格 Web finding 契约，扫描开始时加载。",
                    "/skills/security-audit/SKILL.md", "ai-audit-engine/skills/security-audit/SKILL.md"},
            {"audit-playbook", "共享审计契约与流程，在 security-audit 之后加载。",
                    "/skills/audit-playbook/SKILL.md", "ai-audit-engine/skills/audit-playbook/SKILL.md"},
            {"language-profiles", "Language-specific audit routing. Load when language is known.",
                    "/skills/language-profiles/SKILL.md", "ai-audit-engine/skills/language-profiles/SKILL.md"},
            {"audit-tactics", "Optional trail heuristics. Load only when choosing or recovering a trail.",
                    "/skills/audit-tactics/SKILL.md", "ai-audit-engine/skills/audit-tactics/SKILL.md"},
    };

    private static final Map<String, String> REFERENCES;
    static {
        Map<String, String> refs = new LinkedHashMap<String, String>();
        refs.put("/skills/audit-playbook/references/playbook.md", "ai-audit-engine/playbook.md");
        refs.put("/skills/audit-playbook/references/engine-notes.md", "ai-audit-engine/engine-notes.md");
        refs.put("/skills/audit-playbook/references/coverage-completeness.md", "ai-audit-engine/coverage-completeness.md");
        refs.put("/skills/language-profiles/references/language-profiles.md", "ai-audit-engine/language-profiles.md");
        // Named language profiles are part of the packed skill contract.  They
        // must be addressable through the same virtual reader as the index;
        // otherwise the model receives a routing instruction that ends in a
        // "skill path not found" response and silently falls back to generic
        // rules (a common source of Java/PHP sink and framework omissions).
        refs.put("/skills/language-profiles/references/java.md", "ai-audit-engine/language-profiles/java.md");
        refs.put("/skills/language-profiles/references/php.md", "ai-audit-engine/language-profiles/php.md");
        refs.put("/skills/language-profiles/references/csharp.md", "ai-audit-engine/language-profiles/csharp.md");
        refs.put("/skills/language-profiles/references/python.md", "ai-audit-engine/language-profiles/python.md");
        refs.put("/skills/audit-tactics/references/audit-tactics.md", "ai-audit-engine/audit-tactics.md");
        REFERENCES = Collections.unmodifiableMap(refs);
    }

    private final List<SkillEntry> skills;
    private final AiMemDocumentStore documents;

    private PiSkillCatalog(List<SkillEntry> skills, AiMemDocumentStore documents) {
        this.skills = skills;
        this.documents = documents;
    }

    static PiSkillCatalog load(AuditSkillRegistry registry) {
        return load(registry, null);
    }

    static PiSkillCatalog load(AuditSkillRegistry registry, AiMemDocumentStore documents) {
        List<SkillEntry> skills = new ArrayList<SkillEntry>();
        for (int i = 0; i < PACKED.length; i++) {
            String[] row = PACKED[i];
            String body = documents != null
                    ? documents.packedBody(row[0], row[3])
                    : readClasspath(row[3]);
            String description = documents != null
                    ? documents.packedDescription(row[0], row[1])
                    : row[1];
            skills.add(new SkillEntry(row[0], description, row[2], body, null));
        }
        if (registry != null) {
            List<SkillManifest> manifests = registry.all();
            if (manifests != null) {
                for (SkillManifest manifest : manifests) {
                    if (manifest == null || !StringUtils.hasText(manifest.getId())) {
                        continue;
                    }
                    String id = manifest.getId().trim();
                    String location = "/skills/builtin/" + id + "/SKILL.md";
                    String description = StringUtils.hasText(manifest.getDescription())
                            ? manifest.getDescription().trim()
                            : (StringUtils.hasText(manifest.getName()) ? manifest.getName().trim() : id);
                    String body = "# " + (StringUtils.hasText(manifest.getName()) ? manifest.getName() : id) + "\n\n"
                            + (manifest.getPromptSection() == null ? "" : manifest.getPromptSection());
                    skills.add(new SkillEntry(id, description, location, body, manifest));
                }
            }
        }
        return new PiSkillCatalog(skills, documents);
    }

    List<SkillEntry> skills() {
        return Collections.unmodifiableList(skills);
    }

    public String toXml() {
        StringBuilder xml = new StringBuilder();
        xml.append("<available_skills>\n");
        for (SkillEntry skill : skills) {
            xml.append("  <skill>\n");
            xml.append("    <name>").append(escape(skill.name)).append("</name>\n");
            xml.append("    <description>").append(escape(skill.description)).append("</description>\n");
            xml.append("    <location>").append(escape(skill.location)).append("</location>\n");
            xml.append("  </skill>\n");
        }
        xml.append("</available_skills>");
        return xml.toString();
    }

    String readVirtual(String path) {
        String normalized = normalizeSkillPath(path);
        if (normalized == null) {
            return null;
        }
        if ("/skills/ctf-audit-memory/SKILL.md".equals(normalized)) {
            normalized = "/skills/security-audit/SKILL.md";
        }
        for (SkillEntry skill : skills) {
            if (normalized.equals(skill.location)) {
                return skill.body == null ? "" : skill.body;
            }
        }
        if (documents != null) {
            String fromStore = documents.readByVirtualPath(normalized);
            if (fromStore != null) {
                return fromStore;
            }
        }
        String classpath = REFERENCES.get(normalized);
        if (classpath != null) {
            return readClasspath(classpath);
        }
        return null;
    }

    public static boolean isSkillPath(String path) {
        return normalizeSkillPath(path) != null;
    }

    static String normalizeSkillPath(String path) {
        if (!StringUtils.hasText(path)) {
            return null;
        }
        String trimmed = path.trim().replace('\\', '/');
        if (trimmed.startsWith("skills/")) {
            trimmed = "/" + trimmed;
        }
        if (!trimmed.startsWith("/skills/")) {
            return null;
        }
        if (trimmed.contains("..")) {
            return null;
        }
        return trimmed;
    }

    private static String readClasspath(String location) {
        ClassPathResource resource = new ClassPathResource(location);
        if (!resource.exists()) {
            return "";
        }
        try (InputStream in = resource.getInputStream();
             Scanner scanner = new Scanner(in, StandardCharsets.UTF_8.name()).useDelimiter("\\A")) {
            return scanner.hasNext() ? scanner.next() : "";
        } catch (IOException e) {
            return "";
        }
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    static final class SkillEntry {
        private final String name;
        private final String description;
        private final String location;
        private final String body;
        private final SkillManifest manifest;

        private SkillEntry(String name, String description, String location, String body, SkillManifest manifest) {
            this.name = name;
            this.description = description;
            this.location = location;
            this.body = body;
            this.manifest = manifest;
        }

        String name() {
            return name;
        }

        String description() {
            return description;
        }

        String location() {
            return location;
        }
    }
}
