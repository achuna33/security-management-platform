package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.utils.RepoRootResolver;
import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Scanner;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * AI 技能引擎文档库：classpath 内置 + {@code config/ai-audit-engine/} 覆盖。
 * 仅允许白名单文档 id，禁止路径穿越。
 */
@Service
@Slf4j
public class AiMemDocumentStore {

    static final int MAX_CONTENT_CHARS = 512 * 1024;
    private static final long MAX_ZIP_BYTES = 8L * 1024 * 1024;

    private static final Spec[] SPECS = new Spec[]{
            spec("security-audit", "安全审计 Skill", "SKILL",
                    "/skills/security-audit/SKILL.md",
                    "ai-audit-engine/skills/security-audit/SKILL.md",
                    "skills/security-audit/SKILL.md",
                    "扫描开始时加载的主技能"),
            spec("audit-playbook", "审计 Playbook Skill", "SKILL",
                    "/skills/audit-playbook/SKILL.md",
                    "ai-audit-engine/skills/audit-playbook/SKILL.md",
                    "skills/audit-playbook/SKILL.md",
                    "引导加载完整审计契约"),
            spec("language-profiles", "语言画像 Skill", "SKILL",
                    "/skills/language-profiles/SKILL.md",
                    "ai-audit-engine/skills/language-profiles/SKILL.md",
                    "skills/language-profiles/SKILL.md",
                    "按语言按需加载"),
            spec("audit-tactics", "审计策略 Skill", "SKILL",
                    "/skills/audit-tactics/SKILL.md",
                    "ai-audit-engine/skills/audit-tactics/SKILL.md",
                    "skills/audit-tactics/SKILL.md",
                    "线索选择时按需加载"),
            spec("playbook", "审计契约 Playbook", "PLAYBOOK",
                    "/skills/audit-playbook/references/playbook.md",
                    "ai-audit-engine/playbook.md",
                    "playbook.md",
                    "证据门禁与审计流程正文"),
            spec("engine-notes", "引擎约定", "REFERENCE",
                    "/skills/audit-playbook/references/engine-notes.md",
                    "ai-audit-engine/engine-notes.md",
                    "engine-notes.md",
                    "平台 headless 约定"),
            spec("language-profiles-ref", "语言画像正文", "REFERENCE",
                    "/skills/language-profiles/references/language-profiles.md",
                    "ai-audit-engine/language-profiles.md",
                    "language-profiles.md",
                    "语言路由与画像"),
            spec("audit-tactics-ref", "审计策略正文", "REFERENCE",
                    "/skills/audit-tactics/references/audit-tactics.md",
                    "ai-audit-engine/audit-tactics.md",
                    "audit-tactics.md",
                    "可选审计启发式"),
            spec("lang-java-profile", "Java 语言画像", "REFERENCE",
                    "/skills/language-profiles/references/language-profiles/java.md",
                    "ai-audit-engine/language-profiles/java.md",
                    "language-profiles/java.md",
                    "Java 源码/字节码审计要点"),
            spec("lang-php-profile", "PHP 语言画像", "REFERENCE",
                    "/skills/language-profiles/references/language-profiles/php.md",
                    "ai-audit-engine/language-profiles/php.md",
                    "language-profiles/php.md",
                    "PHP 审计要点"),
            spec("lang-csharp-profile", "C# 语言画像", "REFERENCE",
                    "/skills/language-profiles/references/language-profiles/csharp.md",
                    "ai-audit-engine/language-profiles/csharp.md",
                    "language-profiles/csharp.md",
                    "C# / ASP.NET 审计要点"),
            spec("deployment-reachability", "部署与可达性", "REFERENCE",
                    "/skills/audit-playbook/references/deployment-reachability.md",
                    "ai-audit-engine/deployment-reachability.md",
                    "deployment-reachability.md",
                    "代理、容器与多服务可达性"),
            spec("java-bytecode-index", "Java 字节码索引", "REFERENCE",
                    "/skills/audit-playbook/references/java-bytecode-index.md",
                    "ai-audit-engine/java-bytecode-index.md",
                    "java-bytecode-index.md",
                    "JAR/WAR 字节码发现后端"),
    };

    @Value("${analysis.ai-mem.document-dir:}")
    private String documentDir;

    public List<DocumentView> list() {
        List<DocumentView> views = new ArrayList<DocumentView>();
        for (int i = 0; i < SPECS.length; i++) {
            views.add(toView(SPECS[i], false));
        }
        return views;
    }

    public DocumentView get(String id) {
        return toView(requireSpec(id), true);
    }

    public DocumentView save(String id, String content) throws IOException {
        Spec spec = requireSpec(id);
        String text = normalizeContent(content);
        Path file = overrideFile(spec);
        Files.createDirectories(file.getParent());
        Files.write(file, text.getBytes(StandardCharsets.UTF_8));
        log.info("AI 技能文档已覆盖 id={} chars={}", spec.id, text.length());
        return toView(spec, true);
    }

    public DocumentView reset(String id) throws IOException {
        Spec spec = requireSpec(id);
        Path file = overrideFile(spec);
        if (Files.exists(file)) {
            Files.delete(file);
        }
        log.info("AI 技能文档已还原内置 id={}", spec.id);
        return toView(spec, true);
    }

    public byte[] exportZip() throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        ZipOutputStream zip = new ZipOutputStream(buffer);
        try {
            for (int i = 0; i < SPECS.length; i++) {
                Spec spec = SPECS[i];
                zip.putNextEntry(new ZipEntry(spec.overrideRel));
                byte[] bytes = readEffective(spec).getBytes(StandardCharsets.UTF_8);
                zip.write(bytes);
                zip.closeEntry();
            }
        } finally {
            zip.close();
        }
        return buffer.toByteArray();
    }

    public int importZip(MultipartFile file, boolean force) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("ZIP 文件为空");
        }
        if (file.getSize() > MAX_ZIP_BYTES) {
            throw new IllegalArgumentException("ZIP 超过大小上限");
        }
        byte[] zipBytes = readCapped(file.getInputStream(), MAX_ZIP_BYTES);
        Map<String, Spec> byRel = indexByOverrideRel();
        int imported = 0;
        ZipInputStream zip = new ZipInputStream(new java.io.ByteArrayInputStream(zipBytes));
        try {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String name = normalizeZipName(entry.getName());
                if (name == null) {
                    continue;
                }
                Spec spec = byRel.get(name);
                if (spec == null) {
                    continue;
                }
                Path target = overrideFile(spec);
                if (Files.exists(target) && !force) {
                    throw new IllegalArgumentException("文档已有覆盖且未指定覆盖: " + spec.id);
                }
                String content = new String(readCapped(zip, MAX_CONTENT_CHARS * 4L), StandardCharsets.UTF_8);
                save(spec.id, content);
                imported++;
            }
        } finally {
            zip.close();
        }
        if (imported == 0) {
            throw new IllegalArgumentException("ZIP 中没有可识别的 playbook/skill 文件");
        }
        return imported;
    }

    public String readEffectiveClasspath(String classpath) {
        Spec spec = findByClasspath(classpath);
        if (spec == null) {
            return readClasspath(classpath);
        }
        return readEffective(spec);
    }

    public String readByVirtualPath(String virtualPath) {
        Spec spec = findByVirtual(virtualPath);
        return spec == null ? null : readEffective(spec);
    }

    String packedDescription(String skillName, String fallback) {
        Spec spec = findById(skillName);
        if (spec == null) {
            return fallback;
        }
        String body = readEffective(spec);
        String fromFront = frontmatterValue(body, "description");
        return StringUtils.hasText(fromFront) ? fromFront.trim() : spec.description;
    }

    String packedBody(String skillName, String classpathFallback) {
        Spec spec = findById(skillName);
        if (spec == null) {
            return readClasspath(classpathFallback);
        }
        return readEffective(spec);
    }

    private DocumentView toView(Spec spec, boolean includeContent) {
        DocumentView view = new DocumentView();
        view.setId(spec.id);
        view.setName(spec.title);
        view.setKind(spec.kind);
        view.setLocation(spec.virtualPath);
        view.setDescription(spec.description);
        Path override = overrideFile(spec);
        boolean overridden = Files.isRegularFile(override);
        view.setOverridden(overridden);
        String content = readEffective(spec);
        view.setContentChars(content.length());
        if (includeContent) {
            view.setContent(content);
        }
        if ("SKILL".equals(spec.kind)) {
            String fromFront = frontmatterValue(content, "description");
            if (StringUtils.hasText(fromFront)) {
                view.setDescription(fromFront.trim());
            }
        }
        return view;
    }

    private String readEffective(Spec spec) {
        Path override = overrideFile(spec);
        if (Files.isRegularFile(override)) {
            try {
                return new String(Files.readAllBytes(override), StandardCharsets.UTF_8);
            } catch (IOException e) {
                log.warn("读取覆盖文档失败 id={} reason={}", spec.id, e.getMessage());
            }
        }
        return readClasspath(spec.classpath);
    }

    private Path overrideFile(Spec spec) {
        return root().resolve(spec.overrideRel).normalize();
    }

    Path root() {
        if (StringUtils.hasText(documentDir)) {
            return Paths.get(documentDir.trim()).toAbsolutePath().normalize();
        }
        return RepoRootResolver.resolveRepoRoot().resolve("config/ai-audit-engine");
    }

    void setDocumentDirForTest(String dir) {
        this.documentDir = dir;
    }

    private Spec requireSpec(String id) {
        Spec spec = findById(id);
        if (spec == null) {
            throw new IllegalArgumentException("未知文档: " + id);
        }
        return spec;
    }

    private static Spec findById(String id) {
        if (!StringUtils.hasText(id)) {
            return null;
        }
        String key = id.trim();
        for (int i = 0; i < SPECS.length; i++) {
            if (SPECS[i].id.equals(key)) {
                return SPECS[i];
            }
        }
        return null;
    }

    private static Spec findByClasspath(String classpath) {
        if (!StringUtils.hasText(classpath)) {
            return null;
        }
        for (int i = 0; i < SPECS.length; i++) {
            if (SPECS[i].classpath.equals(classpath)) {
                return SPECS[i];
            }
        }
        return null;
    }

    private static Spec findByVirtual(String virtualPath) {
        if (!StringUtils.hasText(virtualPath)) {
            return null;
        }
        String path = virtualPath.trim();
        if ("/skills/ctf-audit-memory/SKILL.md".equals(path)) {
            path = "/skills/security-audit/SKILL.md";
        }
        for (int i = 0; i < SPECS.length; i++) {
            if (SPECS[i].virtualPath.equals(path)) {
                return SPECS[i];
            }
        }
        return null;
    }

    private Map<String, Spec> indexByOverrideRel() {
        Map<String, Spec> map = new LinkedHashMap<String, Spec>();
        for (int i = 0; i < SPECS.length; i++) {
            map.put(SPECS[i].overrideRel, SPECS[i]);
            map.put("ai-audit-engine/" + SPECS[i].overrideRel, SPECS[i]);
        }
        return map;
    }

    private static String normalizeContent(String content) {
        if (content == null) {
            throw new IllegalArgumentException("内容不能为空");
        }
        if (content.length() > MAX_CONTENT_CHARS) {
            throw new IllegalArgumentException("内容超过上限 " + MAX_CONTENT_CHARS + " 字符");
        }
        return content;
    }

    private static String normalizeZipName(String name) {
        if (!StringUtils.hasText(name)) {
            return null;
        }
        String trimmed = name.trim().replace('\\', '/');
        while (trimmed.startsWith("./")) {
            trimmed = trimmed.substring(2);
        }
        if (trimmed.startsWith("/") || trimmed.contains("..")) {
            return null;
        }
        if (trimmed.toLowerCase(Locale.ROOT).startsWith("ai-audit-engine/")) {
            trimmed = trimmed.substring("ai-audit-engine/".length());
        }
        return trimmed;
    }

    static String frontmatterValue(String markdown, String key) {
        if (!StringUtils.hasText(markdown) || !markdown.startsWith("---")) {
            return null;
        }
        int end = markdown.indexOf("\n---", 3);
        if (end < 0) {
            return null;
        }
        String header = markdown.substring(3, end);
        String prefix = key + ":";
        String[] lines = header.split("\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.startsWith(prefix)) {
                String value = line.substring(prefix.length()).trim();
                if (value.startsWith("\"") && value.endsWith("\"") && value.length() >= 2) {
                    value = value.substring(1, value.length() - 1);
                }
                return value;
            }
        }
        return null;
    }

    static String readClasspath(String location) {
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

    private static byte[] readCapped(InputStream in, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        long total = 0;
        int read;
        while ((read = in.read(buffer)) >= 0) {
            total += read;
            if (total > maxBytes) {
                throw new IllegalArgumentException("内容超过大小上限");
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    private static Spec spec(String id, String title, String kind, String virtualPath,
                             String classpath, String overrideRel, String description) {
        Spec spec = new Spec();
        spec.id = id;
        spec.title = title;
        spec.kind = kind;
        spec.virtualPath = virtualPath;
        spec.classpath = classpath;
        spec.overrideRel = overrideRel;
        spec.description = description;
        return spec;
    }

    private static final class Spec {
        private String id;
        private String title;
        private String kind;
        private String virtualPath;
        private String classpath;
        private String overrideRel;
        private String description;
    }

    @Data
    public static class DocumentView {
        private String id;
        private String name;
        private String kind;
        private String location;
        private String description;
        private boolean overridden;
        private int contentChars;
        private String content;
    }
}
