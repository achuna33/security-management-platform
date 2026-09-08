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
public class GemfileLockParser {

    private static final Pattern GEM_LINE = Pattern.compile(
            "^\\s{4}([A-Za-z0-9._\\-]+)\\s+\\(([0-9][^)]+)\\)",
            Pattern.MULTILINE);

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        Matcher matcher = GEM_LINE.matcher(content);
        while (matcher.find()) {
            String name = matcher.group(1);
            String version = matcher.group(2).trim();
            if (version.contains(",")) {
                version = version.split(",")[0].trim();
            }
            ResolvedDependency dep = DependencyBuilders.lock(
                    EcosystemNormalizer.RUBYGEMS, name, version, sourcePath, true, "runtime");
            deduped.put(dep.dedupeKey(), dep);
        }
        deps.addAll(deduped.values());
        return deps;
    }
}
