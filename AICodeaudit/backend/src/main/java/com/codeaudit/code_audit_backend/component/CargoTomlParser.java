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
public class CargoTomlParser {

    private static final Pattern DEP_SECTION = Pattern.compile(
            "\\[(?:target\\.[^\\]]+\\.)?(dev-)?dependencies\\]");
    private static final Pattern SIMPLE_DEP = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9_\\-]*)\\s*=\\s*\"([^\"]+)\"\\s*$",
            Pattern.MULTILINE);
    private static final Pattern TABLE_DEP = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9_\\-]*)\\s*=\\s*\\{\\s*version\\s*=\\s*\"([^\"]+)\"",
            Pattern.MULTILINE);
    private static final Pattern WORKSPACE_TRUE = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9_\\-]*)\\s*=\\s*\\{\\s*workspace\\s*=\\s*true",
            Pattern.MULTILINE);
    private static final Pattern WORKSPACE_SHORT = Pattern.compile(
            "^\\s*([A-Za-z0-9][A-Za-z0-9_\\-]*)\\.workspace\\s*=\\s*true\\s*$",
            Pattern.MULTILINE);

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        return parse(bytes, sourcePath, null);
    }

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath, CargoWorkspaceRegistry workspace) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        Matcher sectionMatcher = DEP_SECTION.matcher(content);
        while (sectionMatcher.find()) {
            boolean dev = sectionMatcher.group(1) != null;
            String scope = dev ? "dev" : "runtime";
            int start = sectionMatcher.end();
            int end = content.length();
            Matcher next = Pattern.compile("\\n\\[").matcher(content.substring(start));
            if (next.find()) {
                end = start + next.start();
            }
            parseBlock(content.substring(start, end), sourcePath, scope, workspace, deduped);
        }
        deps.addAll(deduped.values());
        return deps;
    }

    private void parseBlock(
            String block,
            String sourcePath,
            String scope,
            CargoWorkspaceRegistry workspace,
            Map<String, ResolvedDependency> deduped) {
        Matcher simple = SIMPLE_DEP.matcher(block);
        while (simple.find()) {
            addDep(simple.group(1), simple.group(2), sourcePath, scope, deduped);
        }
        Matcher table = TABLE_DEP.matcher(block);
        while (table.find()) {
            addDep(table.group(1), table.group(2), sourcePath, scope, deduped);
        }
        if (workspace == null || workspace.isEmpty() || !workspace.appliesTo(sourcePath)) {
            return;
        }
        Matcher workspaceTrue = WORKSPACE_TRUE.matcher(block);
        while (workspaceTrue.find()) {
            resolveWorkspaceDep(workspaceTrue.group(1), workspace, sourcePath, scope, deduped);
        }
        Matcher workspaceShort = WORKSPACE_SHORT.matcher(block);
        while (workspaceShort.find()) {
            resolveWorkspaceDep(workspaceShort.group(1), workspace, sourcePath, scope, deduped);
        }
    }

    private void resolveWorkspaceDep(
            String name,
            CargoWorkspaceRegistry workspace,
            String sourcePath,
            String scope,
            Map<String, ResolvedDependency> deduped) {
        String version = workspace.resolveVersion(name);
        if (StringUtils.hasText(version)) {
            addDep(name, version, sourcePath, scope, deduped);
        }
    }

    private void addDep(
            String name,
            String version,
            String sourcePath,
            String scope,
            Map<String, ResolvedDependency> deduped) {
        if (!StringUtils.hasText(name) || !PackageJsonParser.looksLikeExactVersion(version)) {
            return;
        }
        ResolvedDependency resolved = DependencyBuilders.manifest(
                EcosystemNormalizer.CRATES_IO, name, version.trim(), sourcePath, true, scope);
        deduped.put(resolved.dedupeKey(), resolved);
    }
}
