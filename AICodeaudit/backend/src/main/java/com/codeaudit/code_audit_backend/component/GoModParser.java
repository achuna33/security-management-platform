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

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        for (String rawLine : content.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (!StringUtils.hasText(line) || line.startsWith("//")) {
                continue;
            }
            if (line.startsWith("require ")) {
                line = line.substring("require ".length()).trim();
            }
            Matcher matcher = REQUIRE_LINE.matcher(line);
            if (!matcher.find()) {
                continue;
            }
            String module = matcher.group(1);
            String version = matcher.group(2);
            if (module.contains("/go.mod")) {
                continue;
            }
            ResolvedDependency dep = DependencyBuilders.lock(
                    EcosystemNormalizer.GO, module, version, sourcePath, true, "runtime");
            deduped.put(dep.dedupeKey(), dep);
        }
        deps.addAll(deduped.values());
        return deps;
    }
}
