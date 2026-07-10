package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Gradle Version Catalog 索引，供 build.gradle 解析 {@code libs.xxx} 引用。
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

    private final Map<String, String> versions = new HashMap<String, String>();
    private final Map<String, Entry> libraries = new HashMap<String, Entry>();

    public void ingest(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        ingestVersions(extractSection(content, "[versions]"));
        ingestLibraries(extractSection(content, "[libraries]"));
    }

    public Entry resolve(String alias) {
        if (!StringUtils.hasText(alias)) {
            return null;
        }
        return libraries.get(alias.trim());
    }

    public Map<String, Entry> getLibraries() {
        return libraries;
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
