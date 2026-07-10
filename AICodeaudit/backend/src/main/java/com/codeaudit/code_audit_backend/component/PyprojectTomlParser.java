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
public class PyprojectTomlParser {

    private static final Pattern PEP621_DEP = Pattern.compile(
            "^\\s*\"?([A-Za-z0-9][A-Za-z0-9._\\-]*)\"?\\s*=\\s*\"([^\"]+)\"",
            Pattern.MULTILINE);
    private static final Pattern POETRY_DEP = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9._\\-]*)\\s*=\\s*\"([^\"]+)\"",
            Pattern.MULTILINE);

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        if (content.contains("[project]") || content.contains("[project.dependencies]")) {
            parseSection(content, "\\[project\\.dependencies\\]", PEP621_DEP, sourcePath, deduped);
        }
        if (content.contains("[tool.poetry.dependencies]")) {
            parseSection(content, "\\[tool\\.poetry\\.dependencies\\]", POETRY_DEP, sourcePath, deduped);
        }
        deps.addAll(deduped.values());
        return deps;
    }

    private void parseSection(
            String content,
            String sectionPattern,
            Pattern depPattern,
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
        Matcher dep = depPattern.matcher(block);
        while (dep.find()) {
            String name = dep.group(1);
            String version = dep.group(2);
            if ("python".equalsIgnoreCase(name)) {
                continue;
            }
            if (!PackageJsonParser.looksLikeExactVersion(version)) {
                continue;
            }
            ResolvedDependency resolved = DependencyBuilders.manifest(
                    EcosystemNormalizer.PYPI, name, version, sourcePath, true, "runtime");
            deduped.put(resolved.dedupeKey(), resolved);
        }
    }
}
