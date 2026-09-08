package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Gradle 多模块 {@code settings.gradle(.kts)} 中的 include 映射。
 */
public class GradleModuleRegistry {

    private static final Pattern INCLUDE_QUOTED = Pattern.compile(
            "include\\s*\\(\\s*([^)]+)\\)|include\\s+['\"]([^'\"]+)['\"]",
            Pattern.MULTILINE);

    private final Map<String, String> moduleToDirectory = new HashMap<String, String>();

    public void ingest(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Matcher matcher = INCLUDE_QUOTED.matcher(content);
        while (matcher.find()) {
            String group = matcher.group(1);
            if (StringUtils.hasText(group)) {
                parseIncludeList(group);
            } else {
                register(matcher.group(2));
            }
        }
    }

    private void parseIncludeList(String raw) {
        Matcher quoted = Pattern.compile("['\"]([^'\"]+)['\"]").matcher(raw);
        while (quoted.find()) {
            register(quoted.group(1));
        }
    }

    public void register(String projectPath) {
        if (!StringUtils.hasText(projectPath)) {
            return;
        }
        String normalized = normalizeProjectPath(projectPath.trim());
        String directory = toDirectory(normalized);
        moduleToDirectory.put(normalized, directory);
    }

    public String resolveDirectory(String projectRef) {
        if (!StringUtils.hasText(projectRef)) {
            return null;
        }
        String normalized = normalizeProjectPath(projectRef.trim());
        String dir = moduleToDirectory.get(normalized);
        if (dir != null) {
            return dir;
        }
        if (normalized.startsWith(":")) {
            return toDirectory(normalized);
        }
        return null;
    }

    static String normalizeProjectPath(String projectPath) {
        String trimmed = projectPath.trim();
        if (trimmed.startsWith(":")) {
            return trimmed;
        }
        return ":" + trimmed;
    }

    static String toDirectory(String normalizedProjectPath) {
        if (!StringUtils.hasText(normalizedProjectPath)) {
            return null;
        }
        String path = normalizedProjectPath.startsWith(":") ? normalizedProjectPath.substring(1) : normalizedProjectPath;
        return path.replace(':', '/');
    }
}
