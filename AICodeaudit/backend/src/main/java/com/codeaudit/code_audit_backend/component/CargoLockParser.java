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
public class CargoLockParser {

    private static final Pattern PACKAGE_BLOCK = Pattern.compile(
            "^\\s*name\\s*=\\s*\"([^\"]+)\"\\s*$", Pattern.MULTILINE);
    private static final Pattern VERSION_LINE = Pattern.compile(
            "^\\s*version\\s*=\\s*\"([^\"]+)\"\\s*$", Pattern.MULTILINE);

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        String[] blocks = content.split("\\[\\[package\\]\\]");
        for (String block : blocks) {
            if (!StringUtils.hasText(block)) {
                continue;
            }
            Matcher nameMatcher = PACKAGE_BLOCK.matcher(block);
            Matcher versionMatcher = VERSION_LINE.matcher(block);
            if (nameMatcher.find() && versionMatcher.find()) {
                String name = nameMatcher.group(1);
                String version = versionMatcher.group(1);
                ResolvedDependency dep = DependencyBuilders.lock(
                        EcosystemNormalizer.CRATES_IO, name, version, sourcePath, false, "runtime");
                deduped.put(dep.dedupeKey(), dep);
            }
        }
        deps.addAll(deduped.values());
        return deps;
    }
}
