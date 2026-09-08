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
public class YarnLockParser {

    private static final Pattern ENTRY_HEADER = Pattern.compile(
            "^\"?((?:@[^@\\s]+/[^\\s:]+|[^\\s:@]+)(?:@[^\\s:]+)?)\"?:\\s*$");
    private static final Pattern BERRY_ENTRY_HEADER = Pattern.compile("^\"([^\"]+)\":\\s*$");
    private static final Pattern VERSION_LINE_CLASSIC = Pattern.compile("^\\s+version\\s+\"([^\"]+)\"");
    private static final Pattern VERSION_LINE_BERRY = Pattern.compile("^\\s+version:\\s+\"?([^\\s\"#]+)\"?\\s*$");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        String[] lines = content.split("\\r?\\n");
        String currentKey = null;
        for (String line : lines) {
            Matcher berryHeader = BERRY_ENTRY_HEADER.matcher(line);
            if (berryHeader.matches()) {
                String key = berryHeader.group(1);
                currentKey = key != null && key.startsWith("__") ? null : key;
                continue;
            }
            Matcher header = ENTRY_HEADER.matcher(line);
            if (header.matches()) {
                String key = header.group(1);
                currentKey = key != null && key.startsWith("__") ? null : key;
                continue;
            }
            Matcher versionLine = VERSION_LINE_CLASSIC.matcher(line);
            if (!versionLine.matches()) {
                versionLine = VERSION_LINE_BERRY.matcher(line);
            }
            if (versionLine.matches() && StringUtils.hasText(currentKey)) {
                String version = versionLine.group(1);
                String name = yarnKeyToPackageName(currentKey);
                if (StringUtils.hasText(name) && StringUtils.hasText(version)) {
                    ResolvedDependency dep = DependencyBuilders.lock(
                            EcosystemNormalizer.NPM, name, version, sourcePath, true, "runtime");
                    deduped.put(dep.dedupeKey(), dep);
                }
            }
        }
        deps.addAll(deduped.values());
        return deps;
    }

    static String yarnKeyToPackageName(String key) {
        if (!StringUtils.hasText(key)) {
            return null;
        }
        String trimmed = key.trim();
        int npmProto = trimmed.indexOf("@npm:");
        if (npmProto > 0) {
            trimmed = trimmed.substring(0, npmProto);
        }
        int at = trimmed.lastIndexOf('@');
        if (at <= 0) {
            return trimmed;
        }
        if (trimmed.startsWith("@")) {
            int secondAt = trimmed.indexOf('@', 1);
            if (secondAt > 0) {
                return trimmed.substring(0, secondAt);
            }
        }
        return trimmed.substring(0, at);
    }
}
