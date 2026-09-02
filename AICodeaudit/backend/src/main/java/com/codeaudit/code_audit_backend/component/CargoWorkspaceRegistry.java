package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cargo workspace {@code [workspace.dependencies]} 索引，供成员 crate 的 {@code workspace = true} 引用。
 */
public class CargoWorkspaceRegistry {

    private static final Pattern SIMPLE_DEP = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9_\\-]*)\\s*=\\s*\"([^\"]+)\"\\s*$",
            Pattern.MULTILINE);
    private static final Pattern TABLE_DEP = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9_\\-]*)\\s*=\\s*\\{\\s*version\\s*=\\s*\"([^\"]+)\"",
            Pattern.MULTILINE);
    private static final Pattern QUOTED_MEMBER = Pattern.compile("\"([^\"]+)\"");

    private final Map<String, String> versions = new HashMap<String, String>();
    private final List<String> memberPatterns = new ArrayList<String>();

    public void ingest(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        if (!content.contains("[workspace")) {
            return;
        }
        parseMembers(content);
        String block = extractSection(content, "[workspace.dependencies]");
        if (!StringUtils.hasText(block)) {
            return;
        }
        Matcher simple = SIMPLE_DEP.matcher(block);
        while (simple.find()) {
            putVersion(simple.group(1), simple.group(2));
        }
        Matcher table = TABLE_DEP.matcher(block);
        while (table.find()) {
            putVersion(table.group(1), table.group(2));
        }
    }

    public String resolveVersion(String crateName) {
        if (!StringUtils.hasText(crateName)) {
            return null;
        }
        return versions.get(crateName.trim());
    }

    public boolean isEmpty() {
        return versions.isEmpty();
    }

    public boolean appliesTo(String cargoTomlPath) {
        if (memberPatterns.isEmpty()) {
            return true;
        }
        if (!StringUtils.hasText(cargoTomlPath)) {
            return false;
        }
        String dir = directoryOf(cargoTomlPath);
        for (String pattern : memberPatterns) {
            if (matchesMember(dir, pattern)) {
                return true;
            }
        }
        return false;
    }

    private void parseMembers(String content) {
        memberPatterns.clear();
        String workspaceBlock = extractSection(content, "[workspace]");
        if (!StringUtils.hasText(workspaceBlock)) {
            return;
        }
        int membersIdx = workspaceBlock.indexOf("members");
        if (membersIdx < 0) {
            return;
        }
        int bracketStart = workspaceBlock.indexOf('[', membersIdx);
        if (bracketStart < 0) {
            return;
        }
        int bracketEnd = workspaceBlock.indexOf(']', bracketStart);
        if (bracketEnd < 0) {
            return;
        }
        Matcher quoted = QUOTED_MEMBER.matcher(workspaceBlock.substring(bracketStart, bracketEnd + 1));
        while (quoted.find()) {
            String member = quoted.group(1).trim();
            if (StringUtils.hasText(member)) {
                memberPatterns.add(member);
            }
        }
    }


    private static String directoryOf(String cargoTomlPath) {
        String normalized = cargoTomlPath.replace('\\', '/');
        if ("Cargo.toml".equalsIgnoreCase(normalized)) {
            return "";
        }
        int idx = normalized.lastIndexOf("/Cargo.toml");
        if (idx < 0) {
            return normalized;
        }
        return normalized.substring(0, idx);
    }

    private static boolean matchesMember(String dir, String pattern) {
        if (!StringUtils.hasText(pattern)) {
            return false;
        }
        if (pattern.contains("*")) {
            String regex = "^" + pattern.replace(".", "\\.").replace("*", "[^/]+") + "$";
            return dir.matches(regex);
        }
        return dir.equals(pattern);
    }

    private void putVersion(String name, String version) {
        if (!StringUtils.hasText(name) || !PackageJsonParser.looksLikeExactVersion(version)) {
            return;
        }
        versions.put(name.trim(), version.trim());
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
}
