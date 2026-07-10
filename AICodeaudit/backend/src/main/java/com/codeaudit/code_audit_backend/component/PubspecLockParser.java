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

/**
 * 解析 Dart/Flutter {@code pubspec.lock}（YAML 锁文件）。
 */
@Component
@Slf4j
public class PubspecLockParser {

    private static final Pattern PACKAGE_KEY = Pattern.compile("^  ([a-zA-Z0-9_]+):\\s*$");
    private static final Pattern DEPENDENCY_LINE = Pattern.compile("^\\s+dependency:\\s*\"?([^\"\\n]+)\"?\\s*$");
    private static final Pattern SOURCE_LINE = Pattern.compile("^\\s+source:\\s*(\\S+)\\s*$");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        int packagesIdx = content.indexOf("packages:");
        if (packagesIdx < 0) {
            return deps;
        }
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        String[] lines = content.substring(packagesIdx).split("\\r?\\n");
        String currentPackage = null;
        String currentSource = null;
        String currentVersion = null;
        String currentDependency = null;
        boolean inPackages = false;
        for (String rawLine : lines) {
            if ("packages:".equals(rawLine.trim())) {
                inPackages = true;
                continue;
            }
            if (!inPackages) {
                continue;
            }
            if (rawLine.startsWith("sdks:")) {
                break;
            }
            Matcher key = PACKAGE_KEY.matcher(rawLine);
            if (key.matches()) {
                flushPackage(currentPackage, currentSource, currentVersion, currentDependency, sourcePath, deduped);
                currentPackage = key.group(1);
                currentSource = null;
                currentVersion = null;
                currentDependency = null;
                continue;
            }
            Matcher version = VERSION_LINE.matcher(rawLine);
            if (version.matches()) {
                currentVersion = version.group(1);
                continue;
            }
            Matcher dependency = DEPENDENCY_LINE.matcher(rawLine);
            if (dependency.matches()) {
                currentDependency = dependency.group(1);
                continue;
            }
            Matcher source = SOURCE_LINE.matcher(rawLine);
            if (source.matches()) {
                currentSource = source.group(1);
            }
        }
        flushPackage(currentPackage, currentSource, currentVersion, currentDependency, sourcePath, deduped);
        deps.addAll(deduped.values());
        return deps;
    }

    private static final Pattern VERSION_LINE = Pattern.compile("^\\s+version:\\s*\"([^\"]+)\"\\s*$");

    private void flushPackage(
            String name,
            String source,
            String version,
            String dependencyKind,
            String sourcePath,
            Map<String, ResolvedDependency> deduped) {
        if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
            return;
        }
        if (!"hosted".equalsIgnoreCase(source)) {
            return;
        }
        if (!PackageJsonParser.looksLikeExactVersion(version)) {
            return;
        }
        boolean direct = StringUtils.hasText(dependencyKind)
                && dependencyKind.toLowerCase().startsWith("direct");
        String scope = StringUtils.hasText(dependencyKind) && dependencyKind.contains("dev") ? "dev" : "runtime";
        ResolvedDependency dep = DependencyBuilders.lock(
                EcosystemNormalizer.PUB, name, version.trim(), sourcePath, direct, scope);
        deduped.put(dep.dedupeKey(), dep);
    }
}
