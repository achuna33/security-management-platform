package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 静态解析 SBT {@code build.sbt} / {@code *.sbt} 中的 libraryDependencies。
 */
@Component
@Slf4j
public class SbtBuildParser {

    private static final Pattern LIB_DEPS = Pattern.compile(
            "libraryDependencies\\s*\\+=\\s*"
                    + "(?:Seq\\s*\\(\\s*)?"
                    + "[\"']([^\"']+)[\"']\\s*%\\s*[\"']([^\"']+)[\"']\\s*%\\s*[\"']([^\"']+)[\"']",
            Pattern.MULTILINE);

    private static final Pattern LIB_DEPS_SEQ = Pattern.compile(
            "[\"']([^\"']+)[\"']\\s*%\\s*[\"']([^\"']+)[\"']\\s*%\\s*[\"']([^\"']+)[\"']");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Matcher matcher = LIB_DEPS.matcher(content);
        while (matcher.find()) {
            addDependency(matcher.group(1), matcher.group(2), matcher.group(3), sourcePath, deps);
        }
        if (deps.isEmpty() && content.contains("libraryDependencies")) {
            Matcher seq = LIB_DEPS_SEQ.matcher(content);
            while (seq.find()) {
                addDependency(seq.group(1), seq.group(2), seq.group(3), sourcePath, deps);
            }
        }
        return deps;
    }

    private void addDependency(
            String org,
            String name,
            String version,
            String sourcePath,
            List<ResolvedDependency> deps) {
        String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(org, name);
        if (coordinate == null) {
            return;
        }
        String scope = "compile";
        if (StringUtils.hasText(name)) {
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.contains("test") || lower.startsWith("scalatest")) {
                scope = "test";
            }
        }
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        deps.add(ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(coordinate)
                .version(StringUtils.hasText(version) ? version.trim() : null)
                .scope(scope)
                .sourcePath(sourcePath)
                .direct(true)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence(unresolved ? "unresolved" : "medium")
                .resolutionSource("manifest")
                .build());
    }
}
