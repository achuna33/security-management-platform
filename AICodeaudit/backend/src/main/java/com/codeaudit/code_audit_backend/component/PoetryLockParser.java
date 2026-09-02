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
public class PoetryLockParser {

    private static final Pattern PACKAGE_NAME = Pattern.compile("^name\\s*=\\s*\"([^\"]+)\"");
    private static final Pattern PACKAGE_VERSION = Pattern.compile("^version\\s*=\\s*\"([^\"]+)\"");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        String pendingName = null;
        for (String rawLine : content.split("\\r?\\n")) {
            String line = rawLine.trim();
            Matcher name = PACKAGE_NAME.matcher(line);
            if (name.matches()) {
                pendingName = name.group(1);
                continue;
            }
            Matcher version = PACKAGE_VERSION.matcher(line);
            if (version.matches() && StringUtils.hasText(pendingName)) {
                ResolvedDependency dep = DependencyBuilders.lock(
                        EcosystemNormalizer.PYPI, pendingName, version.group(1), sourcePath, false, "runtime");
                deduped.put(dep.dedupeKey(), dep);
                pendingName = null;
            }
        }
        deps.addAll(deduped.values());
        return deps;
    }
}
