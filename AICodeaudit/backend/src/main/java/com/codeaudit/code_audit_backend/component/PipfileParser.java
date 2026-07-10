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
public class PipfileParser {

    private static final Pattern PACKAGE_LINE = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9._\\-]*)\\s*=\\s*\"([^\"]+)\"");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        parseSection(content, "\\[packages\\]", "runtime", sourcePath, deduped);
        parseSection(content, "\\[dev-packages\\]", "test", sourcePath, deduped);
        deps.addAll(deduped.values());
        return deps;
    }

    private void parseSection(
            String content,
            String sectionPattern,
            String scope,
            String sourcePath,
            Map<String, ResolvedDependency> deduped) {
        Matcher section = Pattern.compile(sectionPattern).matcher(content);
        if (!section.find()) {
            return;
        }
        int start = section.end();
        int end = content.length();
        Matcher next = Pattern.compile("\\n\\[").matcher(content.substring(start));
        if (next.find()) {
            end = start + next.start();
        }
        String block = content.substring(start, end);
        Matcher line = PACKAGE_LINE.matcher(block);
        while (line.find()) {
            String name = line.group(1);
            String version = PipfileLockParser.stripVersionPrefix(line.group(2));
            if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
                continue;
            }
            if (!version.startsWith("==") && !PackageJsonParser.looksLikeExactVersion(version)) {
                continue;
            }
            if (version.startsWith("==")) {
                version = version.substring(2).trim();
            }
            ResolvedDependency dep = DependencyBuilders.manifest(
                    EcosystemNormalizer.PYPI, name, version, sourcePath, true, scope);
            deduped.put(dep.dedupeKey(), dep);
        }
    }
}
