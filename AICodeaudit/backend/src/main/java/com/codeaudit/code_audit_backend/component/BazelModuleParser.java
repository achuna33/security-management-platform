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
 * 解析 Bazel {@code MODULE.bazel} 中的 Maven 坐标（rules_jvm_external maven.install 等）。
 */
@Component
@Slf4j
public class BazelModuleParser {

    private static final Pattern QUOTED_MAVEN = Pattern.compile(
            "['\"]([A-Za-z0-9_.\\-]+:[A-Za-z0-9_.\\-]+:[^'\"\\s]+)['\"]");
    private static final Pattern ARTIFACT_CALL = Pattern.compile(
            "artifact\\s*\\(\\s*['\"]([^'\"]+)['\"]\\s*,\\s*['\"]([^'\"]+)['\"]\\s*,\\s*['\"]([^'\"]+)['\"]",
            Pattern.MULTILINE);

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        collectQuotedMaven(content, sourcePath, deduped);
        Matcher artifact = ARTIFACT_CALL.matcher(content);
        while (artifact.find()) {
            addMaven(artifact.group(1), artifact.group(2), artifact.group(3), sourcePath, deduped);
        }
        deps.addAll(deduped.values());
        return deps;
    }

    static void collectQuotedMaven(String content, String sourcePath, Map<String, ResolvedDependency> deduped) {
        Matcher matcher = QUOTED_MAVEN.matcher(content);
        while (matcher.find()) {
            String raw = matcher.group(1);
            if (!StringUtils.hasText(raw)) {
                continue;
            }
            String[] parts = raw.split(":");
            if (parts.length < 3) {
                continue;
            }
            addMaven(parts[0], parts[1], parts[2], sourcePath, deduped);
        }
    }

    private static void addMaven(
            String groupId,
            String artifactId,
            String version,
            String sourcePath,
            Map<String, ResolvedDependency> deduped) {
        ResolvedDependency dep = PurlCoordinateParser.buildMaven(
                groupId, artifactId, version, sourcePath, "medium", "manifest");
        if (dep != null) {
            deduped.put(dep.dedupeKey(), dep);
        }
    }
}
