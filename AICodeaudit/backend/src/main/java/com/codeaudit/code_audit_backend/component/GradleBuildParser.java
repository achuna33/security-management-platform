package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 静态解析 Gradle {@code build.gradle} / {@code build.gradle.kts} 中的 Maven 坐标依赖。
 */
@Component
@Slf4j
@lombok.RequiredArgsConstructor
public class GradleBuildParser {

    private final MavenPomParser mavenPomParser;

    private static final String CONFIGS =
            "(?:implementation|api|compile|runtimeOnly|compileOnly|testImplementation|"
                    + "testRuntimeOnly|testCompileOnly|annotationProcessor|kapt|ksp|classpath|"
                    + "developmentOnly|debugImplementation|releaseImplementation|"
                    + "androidTestImplementation|compileOnlyApi|runtimeOnlyApi|"
                    + "runtimeClasspath|compileClasspath)";

    private static final Pattern PLATFORM_COORD = Pattern.compile(
            "(?:platform|enforcedPlatform)\\s*\\(\\s*['\"]([^'\"\\s]+:[^'\"\\s]+:[^'\"\\s]+)['\"]",
            Pattern.MULTILINE);

    private static final Pattern QUOTED_COORD = Pattern.compile(
            CONFIGS
                    + "(?!\\s*(?:\\(|\\s)\\s*project\\()"
                    + "\\s*(?:\\(|\\s)"
                    + "['\"]([^'\"]+)['\"]",
            Pattern.MULTILINE);

    private static final Pattern MAP_STYLE = Pattern.compile(
            CONFIGS
                    + "\\s*(?:\\(|\\s)[^)]*?"
                    + "group\\s*[:=]\\s*['\"]([^'\"]+)['\"]"
                    + "[^)]*?name\\s*[:=]\\s*['\"]([^'\"]+)['\"]"
                    + "(?:[^)]*?version\\s*[:=]\\s*['\"]([^'\"]+)['\"])?",
            Pattern.MULTILINE | Pattern.DOTALL);

    private static final Pattern LIBS_BUNDLE_REF = Pattern.compile(
            CONFIGS + "\\s*(?:\\(|\\s)\\s*libs\\.bundles\\.([\\w.-]+)",
            Pattern.MULTILINE);

    private static final Pattern LIBS_REF = Pattern.compile(
            CONFIGS + "\\s*(?:\\(|\\s)\\s*libs\\.([\\w.-]+)",
            Pattern.MULTILINE);

    private static final Pattern PROJECT_REF = Pattern.compile(
            CONFIGS + "\\s*(?:\\(|\\s)\\s*project\\(['\"](:[^'\"]+)['\"]\\)",
            Pattern.MULTILINE);

    /** 顶层 / ext 块内的简单字面量版本赋值。 */
    private static final Pattern VERSION_ASSIGN = Pattern.compile(
            "(?:^|\\n)\\s*(?:ext\\s*\\.?\\s*)?([A-Za-z_][\\w]*)\\s*=\\s*['\"]([^'\"]+)['\"]",
            Pattern.MULTILINE);

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        return parse(bytes, sourcePath, null, null);
    }

    public List<ResolvedDependency> parse(
            byte[] bytes,
            String sourcePath,
            GradleVersionCatalogRegistry catalog) {
        return parse(bytes, sourcePath, catalog, null);
    }

    public List<ResolvedDependency> parse(
            byte[] bytes,
            String sourcePath,
            GradleVersionCatalogRegistry catalog,
            ScaExtractionContext context) {
        return parse(bytes, sourcePath, catalog, context, 0, new HashSet<String>());
    }

    private List<ResolvedDependency> parse(
            byte[] bytes,
            String sourcePath,
            GradleVersionCatalogRegistry catalog,
            ScaExtractionContext context,
            int depth,
            Set<String> visitingModules) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, String> versionVars = loadSimpleVersionVariables(content);
        Map<String, String> bomVersions = loadPlatformBomVersions(content, context);
        Matcher quoted = QUOTED_COORD.matcher(content);
        while (quoted.find()) {
            String raw = expandVersionVariables(quoted.group(1), versionVars);
            addFromCoordinate(raw, inferScope(quoted.group(0)), sourcePath, deps, true, bomVersions);
        }
        Matcher mapStyle = MAP_STYLE.matcher(content);
        while (mapStyle.find()) {
            String groupId = mapStyle.group(1);
            String artifactId = mapStyle.group(2);
            String version = expandVersionVariables(mapStyle.group(3), versionVars);
            String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
            if (coordinate == null) {
                continue;
            }
            addDependency(coordinate, version, inferScope(mapStyle.group(0)), sourcePath, deps, true, bomVersions);
        }
        if (catalog != null) {
            Matcher bundleRef = LIBS_BUNDLE_REF.matcher(content);
            while (bundleRef.find()) {
                String scope = inferScope(bundleRef.group(0));
                for (GradleVersionCatalogRegistry.Entry entry : catalog.resolveBundle(bundleRef.group(1))) {
                    if (entry == null || entry.coordinate() == null) {
                        continue;
                    }
                    addDependency(entry.coordinate(), entry.getVersion(), scope, sourcePath, deps, true, bomVersions);
                }
            }
            Matcher libsRef = LIBS_REF.matcher(content);
            while (libsRef.find()) {
                String alias = libsRef.group(1);
                if (alias.startsWith("bundles.")) {
                    continue;
                }
                GradleVersionCatalogRegistry.Entry entry = catalog.resolve(alias);
                if (entry == null || entry.coordinate() == null) {
                    continue;
                }
                addDependency(entry.coordinate(), entry.getVersion(),
                        inferScope(libsRef.group(0)), sourcePath, deps, true, bomVersions);
            }
        }
        if (context != null && depth < context.maxGradleProjectDepth()) {
            Matcher projectRef = PROJECT_REF.matcher(content);
            while (projectRef.find()) {
                String module = projectRef.group(1);
                if (!StringUtils.hasText(module) || visitingModules.contains(module)) {
                    continue;
                }
                String moduleDir = context.getGradleModules().resolveDirectory(module);
                if (!StringUtils.hasText(moduleDir)) {
                    continue;
                }
                byte[] subBuild = context.findGradleBuildFile(moduleDir);
                if (subBuild == null) {
                    continue;
                }
                visitingModules.add(module);
                String subPath = moduleDir + "/build.gradle";
                List<ResolvedDependency> subDeps = parse(
                        subBuild, subPath, catalog, context, depth + 1, visitingModules);
                visitingModules.remove(module);
                String scope = inferScope(projectRef.group(0));
                for (ResolvedDependency subDep : subDeps) {
                    if (subDep == null || !StringUtils.hasText(subDep.getPackageName())) {
                        continue;
                    }
                    addDependency(subDep.getPackageName(), subDep.getVersion(), scope, sourcePath, deps, false, bomVersions);
                }
            }
        }
        return deps;
    }

    private Map<String, String> loadSimpleVersionVariables(String content) {
        Map<String, String> vars = new HashMap<String, String>();
        if (!StringUtils.hasText(content)) {
            return vars;
        }
        Matcher matcher = VERSION_ASSIGN.matcher(content);
        while (matcher.find()) {
            String name = matcher.group(1);
            String value = matcher.group(2);
            if (!StringUtils.hasText(name) || !StringUtils.hasText(value)) {
                continue;
            }
            // 跳过明显不是版本变量的赋值（坐标、路径）
            if (value.contains(":") || value.contains("/") || value.contains("\\")) {
                continue;
            }
            vars.put(name, value.trim());
        }
        return vars;
    }

    private String expandVersionVariables(String raw, Map<String, String> versionVars) {
        if (!StringUtils.hasText(raw) || versionVars == null || versionVars.isEmpty()) {
            return raw;
        }
        String expanded = raw;
        for (Map.Entry<String, String> entry : versionVars.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            expanded = expanded.replace("${" + name + "}", value);
            expanded = expanded.replace("$" + name, value);
        }
        return expanded;
    }

    private Map<String, String> loadPlatformBomVersions(String content, ScaExtractionContext context) {
        Map<String, String> bomVersions = new HashMap<String, String>();
        if (context == null || !context.hasScanRoot()) {
            return bomVersions;
        }
        Path scanRoot = context.getScanRoot();
        Matcher platform = PLATFORM_COORD.matcher(content);
        while (platform.find()) {
            String raw = platform.group(1);
            String[] parts = raw.split(":");
            if (parts.length < 3) {
                continue;
            }
            bomVersions.putAll(mavenPomParser.loadBomDependencyManagement(
                    parts[0], parts[1], parts[2], scanRoot));
        }
        return bomVersions;
    }

    private void addFromCoordinate(
            String raw,
            String scope,
            String sourcePath,
            List<ResolvedDependency> deps,
            boolean direct,
            Map<String, String> bomVersions) {
        if (!StringUtils.hasText(raw) || raw.startsWith("platform(") || raw.contains("files(")) {
            return;
        }
        String trimmed = raw.trim();
        String[] parts = trimmed.split(":");
        if (parts.length < 2) {
            return;
        }
        String groupId = parts[0];
        String artifactId = parts[1];
        String version = parts.length >= 3 ? parts[2] : null;
        String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
        if (coordinate == null) {
            return;
        }
        if (!StringUtils.hasText(version) && bomVersions != null && bomVersions.containsKey(coordinate)) {
            version = bomVersions.get(coordinate);
        }
        addDependency(coordinate, version, scope, sourcePath, deps, direct, bomVersions);
    }

    private void addDependency(
            String coordinate,
            String version,
            String scope,
            String sourcePath,
            List<ResolvedDependency> deps,
            boolean direct,
            Map<String, String> bomVersions) {
        if (!StringUtils.hasText(version) && bomVersions != null && bomVersions.containsKey(coordinate)) {
            version = bomVersions.get(coordinate);
        }
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        deps.add(ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(coordinate)
                .version(StringUtils.hasText(version) ? version.trim() : null)
                .scope(scope)
                .sourcePath(sourcePath)
                .direct(direct)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence(unresolved ? "unresolved" : "medium")
                .resolutionSource("manifest")
                .build());
    }

    static String inferScope(String declaration) {
        if (declaration == null) {
            return "compile";
        }
        String lower = declaration.toLowerCase(Locale.ROOT);
        if (lower.contains("testimplementation") || lower.contains("testruntimeonly")
                || lower.contains("testcompileonly") || lower.contains("androidtestimplementation")) {
            return "test";
        }
        return "compile";
    }
}
