package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Gradle Version Catalog 索引，供 build.gradle 解析 {@code libs.xxx} / {@code libs.bundles.xxx} 引用。
 */
public class GradleVersionCatalogRegistry {

    private static final Pattern VERSION_LINE = Pattern.compile(
            "^\\s*([\\w.-]+)\\s*=\\s*\"([^\"]+)\"\\s*$", Pattern.MULTILINE);

    private static final Pattern LIB_INLINE_VERSION = Pattern.compile(
            "^\\s*([\\w.-]+)\\s*=\\s*\\{\\s*group\\s*=\\s*\"([^\"]+)\"\\s*,\\s*name\\s*=\\s*\"([^\"]+)\""
                    + "(?:\\s*,\\s*version\\s*=\\s*\"([^\"]+)\")?",
            Pattern.MULTILINE);

    private static final Pattern LIB_VERSION_REF = Pattern.compile(
            "^\\s*([\\w.-]+)\\s*=\\s*\\{\\s*group\\s*=\\s*\"([^\"]+)\"\\s*,\\s*name\\s*=\\s*\"([^\"]+)\""
                    + "\\s*,\\s*version\\.ref\\s*=\\s*\"([^\"]+)\"\\s*\\}",
            Pattern.MULTILINE);

    private static final Pattern LIB_MODULE_INLINE = Pattern.compile(
            "^\\s*([\\w.-]+)\\s*=\\s*\\{\\s*module\\s*=\\s*\"([^:\"]+:[^:\"]+)\""
                    + "(?:\\s*,\\s*version\\s*=\\s*\"([^\"]+)\")?\\s*\\}",
            Pattern.MULTILINE);

    private static final Pattern LIB_MODULE_VERSION_REF = Pattern.compile(
            "^\\s*([\\w.-]+)\\s*=\\s*\\{\\s*module\\s*=\\s*\"([^:\"]+:[^:\"]+)\""
                    + "\\s*,\\s*version\\.ref\\s*=\\s*\"([^\"]+)\"\\s*\\}",
            Pattern.MULTILINE);

    private static final Pattern BUNDLE_LINE = Pattern.compile(
            "^\\s*([\\w.-]+)\\s*=\\s*\\[([^\\]]+)\\]",
            Pattern.MULTILINE);

    private final Map<String, String> versions = new HashMap<String, String>();
    private final Map<String, Entry> libraries = new HashMap<String, Entry>();
    private final Map<String, List<String>> bundles = new HashMap<String, List<String>>();

    public void ingest(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        ingestVersions(extractSection(content, "[versions]"));
        ingestLibraries(extractSection(content, "[libraries]"));
        ingestBundles(extractSection(content, "[bundles]"));
    }

    public Entry resolve(String alias) {
        if (!StringUtils.hasText(alias)) {
            return null;
        }
        String key = alias.trim();
        Entry direct = libraries.get(key);
        if (direct != null) {
            return direct;
        }
        // catalog 别名里的连字符在访问时变成点：libs.jackson-databind -> jackson.databind
        return libraries.get(key.replace('.', '-'));
    }

    /**
     * 解析 {@code libs.bundles.xxx}，返回展开后的 library 条目。
     */
    public List<Entry> resolveBundle(String bundleAlias) {
        if (!StringUtils.hasText(bundleAlias)) {
            return Collections.emptyList();
        }
        String key = bundleAlias.trim();
        List<String> aliases = bundles.get(key);
        if (aliases == null) {
            aliases = bundles.get(key.replace('.', '-'));
        }
        if (aliases == null || aliases.isEmpty()) {
            return Collections.emptyList();
        }
        List<Entry> entries = new ArrayList<Entry>();
        for (String alias : aliases) {
            Entry entry = resolve(alias);
            if (entry != null && entry.coordinate() != null) {
                entries.add(entry);
            }
        }
        return entries;
    }

    public Map<String, Entry> getLibraries() {
        return libraries;
    }

    public Map<String, List<String>> getBundles() {
        return bundles;
    }

    private void ingestVersions(String block) {
        if (!StringUtils.hasText(block)) {
            return;
        }
        Matcher matcher = VERSION_LINE.matcher(block);
        while (matcher.find()) {
            versions.put(matcher.group(1), matcher.group(2));
        }
    }

    private void ingestLibraries(String block) {
        if (!StringUtils.hasText(block)) {
            return;
        }
        Matcher inline = LIB_INLINE_VERSION.matcher(block);
        while (inline.find()) {
            addLibrary(inline.group(1), inline.group(2), inline.group(3), inline.group(4));
        }
        Matcher versionRef = LIB_VERSION_REF.matcher(block);
        while (versionRef.find()) {
            String alias = versionRef.group(1);
            String version = versions.get(versionRef.group(4));
            addLibrary(alias, versionRef.group(2), versionRef.group(3), version);
        }
        Matcher moduleInline = LIB_MODULE_INLINE.matcher(block);
        while (moduleInline.find()) {
            addLibraryFromModule(moduleInline.group(1), moduleInline.group(2), moduleInline.group(3));
        }
        Matcher moduleRef = LIB_MODULE_VERSION_REF.matcher(block);
        while (moduleRef.find()) {
            String version = versions.get(moduleRef.group(3));
            addLibraryFromModule(moduleRef.group(1), moduleRef.group(2), version);
        }
    }

    private void ingestBundles(String block) {
        if (!StringUtils.hasText(block)) {
            return;
        }
        Matcher matcher = BUNDLE_LINE.matcher(block);
        while (matcher.find()) {
            String alias = matcher.group(1).trim();
            String[] parts = matcher.group(2).split(",");
            List<String> libs = new ArrayList<String>();
            for (String part : parts) {
                String cleaned = part.trim().replace("\"", "").replace("'", "");
                if (StringUtils.hasText(cleaned)) {
                    libs.add(cleaned);
                }
            }
            if (!libs.isEmpty()) {
                bundles.put(alias, libs);
            }
        }
    }

    private void addLibraryFromModule(String alias, String module, String version) {
        if (!StringUtils.hasText(module) || !module.contains(":")) {
            return;
        }
        String[] parts = module.split(":", 2);
        if (parts.length < 2) {
            return;
        }
        addLibrary(alias, parts[0], parts[1], version);
    }

    private void addLibrary(String alias, String groupId, String artifactId, String version) {
        if (!StringUtils.hasText(alias) || !StringUtils.hasText(groupId) || !StringUtils.hasText(artifactId)) {
            return;
        }
        libraries.put(alias.trim(), new Entry(groupId.trim(), artifactId.trim(),
                StringUtils.hasText(version) ? version.trim() : null));
    }

    private static String extractSection(String content, String header) {
        int start = content.indexOf(header);
        if (start < 0) {
            return null;
        }
        start += header.length();
        int end = content.length();
        Matcher next = Pattern.compile("\\n\\[").matcher(content.substring(start));
        if (next.find()) {
            end = start + next.start();
        }
        return content.substring(start, end);
    }

    public static final class Entry {
        private final String groupId;
        private final String artifactId;
        private final String version;

        public Entry(String groupId, String artifactId, String version) {
            this.groupId = groupId;
            this.artifactId = artifactId;
            this.version = version;
        }

        public String getGroupId() {
            return groupId;
        }

        public String getArtifactId() {
            return artifactId;
        }

        public String getVersion() {
            return version;
        }

        public String coordinate() {
            return PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
        }
    }
}
