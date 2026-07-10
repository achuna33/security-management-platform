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
 * 解析 iOS/macOS {@code Podfile.lock} 中 PODS 段的已解析 Pod 版本。
 */
@Component
@Slf4j
public class PodfileLockParser {

    private static final Pattern POD_LINE = Pattern.compile(
            "^  - (.+?) \\(([^)]+)\\):?\\s*$");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        int podsIdx = content.indexOf("PODS:");
        if (podsIdx < 0) {
            return deps;
        }
        int endIdx = content.length();
        for (String marker : new String[] {"DEPENDENCIES:", "SPEC REPOS:", "EXTERNAL SOURCES:", "CHECKOUT OPTIONS:",
                "SPEC CHECKSUMS:", "COCOAPODS:"}) {
            int idx = content.indexOf(marker, podsIdx + 5);
            if (idx >= 0 && idx < endIdx) {
                endIdx = idx;
            }
        }
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        String[] lines = content.substring(podsIdx, endIdx).split("\\r?\\n");
        for (String rawLine : lines) {
            Matcher pod = POD_LINE.matcher(rawLine);
            if (!pod.matches()) {
                continue;
            }
            String name = pod.group(1).trim();
            String versionRaw = pod.group(2).trim();
            if (!StringUtils.hasText(name) || versionRaw.startsWith("from ")) {
                continue;
            }
            String version = normalizeVersion(versionRaw);
            if (!PackageJsonParser.looksLikeExactVersion(version)) {
                continue;
            }
            ResolvedDependency dep = DependencyBuilders.lock(
                    EcosystemNormalizer.COCOAPODS, name, version, sourcePath, true, "runtime");
            deduped.put(dep.dedupeKey(), dep);
        }
        deps.addAll(deduped.values());
        return deps;
    }

    private static String normalizeVersion(String versionRaw) {
        if (versionRaw.startsWith("=")) {
            return versionRaw.substring(1).trim();
        }
        return versionRaw;
    }
}
