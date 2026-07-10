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
public class RequirementsTxtParser {

    private static final Pattern REQUIREMENT = Pattern.compile(
            "^([A-Za-z0-9][A-Za-z0-9._\\-]*(?:\\[[^\\]]+\\])?)"
                    + "\\s*(?:==|===)\\s*"
                    + "([^\\s;#]+)");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        for (String rawLine : content.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (!StringUtils.hasText(line) || line.startsWith("#") || line.startsWith("-")) {
                continue;
            }
            Matcher matcher = REQUIREMENT.matcher(line);
            if (!matcher.find()) {
                continue;
            }
            String name = normalizeName(matcher.group(1));
            String version = matcher.group(2);
            if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
                continue;
            }
            ResolvedDependency dep = DependencyBuilders.lock(
                    EcosystemNormalizer.PYPI, name, version, sourcePath, true, "runtime");
            deduped.put(dep.dedupeKey(), dep);
        }
        deps.addAll(deduped.values());
        return deps;
    }

    static String normalizeName(String raw) {
        if (!StringUtils.hasText(raw)) {
            return raw;
        }
        int bracket = raw.indexOf('[');
        return (bracket > 0 ? raw.substring(0, bracket) : raw).trim().toLowerCase();
    }
}
