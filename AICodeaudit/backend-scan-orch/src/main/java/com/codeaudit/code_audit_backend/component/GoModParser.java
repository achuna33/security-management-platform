package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
@Slf4j
public class GoModParser {

    private static final Pattern REQUIRE_LINE = Pattern.compile(
            "^\\s*([A-Za-z0-9._\\-/]+(?:/[A-Za-z0-9._\\-/]+)+)\\s+(v[^\\s]+)");
    private static final Pattern REPLACE_LINE = Pattern.compile(
            "^\\s*([A-Za-z0-9._\\-/]+(?:/[A-Za-z0-9._\\-/]+)+)(?:\\s+(v[^\\s]+))?\\s*=>\\s+(.+)$");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        List<GoRequirement> requirements = new ArrayList<GoRequirement>();
        Map<String, String> replacements = new LinkedHashMap<String, String>();
        String block = "";
        for (String rawLine : content.split("\\r?\\n")) {
            String line = stripInlineComment(rawLine).trim();
            if (!StringUtils.hasText(line) || line.startsWith("//")) {
                continue;
            }
            if ("require (".equals(line)) {
                block = "require";
                continue;
            }
            if ("replace (".equals(line)) {
                block = "replace";
                continue;
            }
            if (")".equals(line)) {
                block = "";
                continue;
            }
            if (line.startsWith("require ")) {
                line = line.substring("require ".length()).trim();
                parseRequire(line, requirements);
                continue;
            }
            if (line.startsWith("replace ")) {
                parseReplace(line.substring("replace ".length()).trim(), replacements);
                continue;
            }
            if ("replace".equals(block)) {
                parseReplace(line, replacements);
                continue;
            }
            if ("require".equals(block) || block.isEmpty()) {
                parseRequire(line, requirements);
            }
        }
        for (GoRequirement requirement : requirements) {
            String replacementVersion = replacementVersion(requirement.module, requirement.version, replacements);
            ResolvedDependency dep = DependencyBuilders.lock(
                    EcosystemNormalizer.GO,
                    requirement.module,
                    StringUtils.hasText(replacementVersion) ? replacementVersion : requirement.version,
                    sourcePath,
                    true,
                    "runtime");
            deduped.put(dep.dedupeKey(), dep);
        }
        deps.addAll(deduped.values());
        return deps;
    }

    private void parseRequire(String line, List<GoRequirement> requirements) {
        Matcher matcher = REQUIRE_LINE.matcher(line != null ? line : "");
        if (!matcher.find()) {
            return;
        }
        String module = matcher.group(1);
        String version = matcher.group(2);
        if (module.contains("/go.mod")) {
            return;
        }
        requirements.add(new GoRequirement(module, version));
    }

    private void parseReplace(String line, Map<String, String> replacements) {
        Matcher matcher = REPLACE_LINE.matcher(line != null ? line : "");
        if (!matcher.find()) {
            return;
        }
        String oldModule = matcher.group(1);
        String oldVersion = matcher.group(2);
        String newVersion = replacementTargetVersion(matcher.group(3));
        if (!StringUtils.hasText(newVersion)) {
            return;
        }
        if (StringUtils.hasText(oldVersion)) {
            replacements.put(oldModule + "@" + oldVersion, newVersion);
        } else {
            replacements.put(oldModule, newVersion);
        }
    }

    private String replacementVersion(String module, String version, Map<String, String> replacements) {
        String exact = replacements.get(module + "@" + version);
        if (StringUtils.hasText(exact)) {
            return exact;
        }
        return replacements.get(module);
    }

    private String replacementTargetVersion(String target) {
        if (!StringUtils.hasText(target)) {
            return null;
        }
        String[] parts = target.trim().split("\\s+");
        if (parts.length == 0) {
            return null;
        }
        String last = parts[parts.length - 1];
        return last.startsWith("v") ? last : null;
    }

    private String stripInlineComment(String line) {
        if (line == null) {
            return "";
        }
        int index = line.indexOf("//");
        return index >= 0 ? line.substring(0, index) : line;
    }

    private static final class GoRequirement {
        private final String module;
        private final String version;

        private GoRequirement(String module, String version) {
            this.module = module;
            this.version = version;
        }
    }
}
