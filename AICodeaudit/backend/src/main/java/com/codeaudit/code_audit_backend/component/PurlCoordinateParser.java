package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 从 Package URL (purl) 解析 OSV 生态坐标。
 */
public final class PurlCoordinateParser {

    private static final Pattern MAVEN_PURL = Pattern.compile(
            "^pkg:maven/([^/@]+)/([^/@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern NPM_PURL = Pattern.compile(
            "^pkg:npm/(@[^@/]+/[^@/]+|[^@/]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern PYPI_PURL = Pattern.compile(
            "^pkg:pypi/([^/@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern COMPOSER_PURL = Pattern.compile(
            "^pkg:composer/([^@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern GO_PURL = Pattern.compile(
            "^pkg:golang/([^@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern CARGO_PURL = Pattern.compile(
            "^pkg:cargo/([^@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern GEM_PURL = Pattern.compile(
            "^pkg:gem/([^@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern NUGET_PURL = Pattern.compile(
            "^pkg:nuget/([^@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern PUB_PURL = Pattern.compile(
            "^pkg:pub/([^@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern COCOAPODS_PURL = Pattern.compile(
            "^pkg:cocoapods/([^@]+)(?:@([^/?]+))?",
            Pattern.CASE_INSENSITIVE);

    private PurlCoordinateParser() {
    }

    public static ResolvedDependency fromPurl(String purl, String sourcePath) {
        if (!StringUtils.hasText(purl)) {
            return null;
        }
        String trimmed = decodePurlSegment(purl.trim());
        ResolvedDependency dep = fromMaven(trimmed, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromNpm(trimmed, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromSimple(trimmed, PYPI_PURL, EcosystemNormalizer.PYPI, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromSimple(trimmed, COMPOSER_PURL, EcosystemNormalizer.PACKAGIST, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromSimple(trimmed, GO_PURL, EcosystemNormalizer.GO, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromSimple(trimmed, CARGO_PURL, EcosystemNormalizer.CRATES_IO, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromSimple(trimmed, GEM_PURL, EcosystemNormalizer.RUBYGEMS, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromSimple(trimmed, NUGET_PURL, EcosystemNormalizer.NUGET, sourcePath);
        if (dep != null) {
            return dep;
        }
        dep = fromSimple(trimmed, PUB_PURL, EcosystemNormalizer.PUB, sourcePath);
        if (dep != null) {
            return dep;
        }
        return fromSimple(trimmed, COCOAPODS_PURL, EcosystemNormalizer.COCOAPODS, sourcePath);
    }

    private static ResolvedDependency fromMaven(String trimmed, String sourcePath) {
        Matcher maven = MAVEN_PURL.matcher(trimmed);
        if (!maven.matches()) {
            return null;
        }
        return buildMaven(maven.group(1), maven.group(2), maven.group(3), sourcePath, "high", "sbom");
    }

    private static ResolvedDependency fromNpm(String trimmed, String sourcePath) {
        Matcher npm = NPM_PURL.matcher(trimmed);
        if (!npm.matches()) {
            return null;
        }
        String packageName = npm.group(1);
        String version = npm.group(2);
        return buildNamed(EcosystemNormalizer.NPM, packageName, version, sourcePath, "high", "sbom", "runtime");
    }

    private static ResolvedDependency fromSimple(
            String trimmed,
            Pattern pattern,
            String ecosystem,
            String sourcePath) {
        Matcher matcher = pattern.matcher(trimmed);
        if (!matcher.matches()) {
            return null;
        }
        return buildNamed(ecosystem, matcher.group(1), matcher.group(2), sourcePath, "high", "sbom", "runtime");
    }

    public static ResolvedDependency buildMaven(
            String groupId,
            String artifactId,
            String version,
            String sourcePath,
            String confidence,
            String source) {
        String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
        if (coordinate == null) {
            return null;
        }
        return buildNamed(EcosystemNormalizer.MAVEN, coordinate, version, sourcePath, confidence, source, "runtime");
    }

    public static ResolvedDependency buildNamed(
            String ecosystem,
            String packageName,
            String version,
            String sourcePath,
            String confidence,
            String source,
            String scope) {
        if (!StringUtils.hasText(packageName)) {
            return null;
        }
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
        return ResolvedDependency.builder()
                .ecosystem(ecosystem)
                .packageName(packageName.trim())
                .version(StringUtils.hasText(version) ? version.trim() : null)
                .scope(StringUtils.hasText(scope) ? scope : "runtime")
                .sourcePath(sourcePath)
                .direct(false)
                .versionResolved(!unresolved && StringUtils.hasText(version))
                .resolutionConfidence(unresolved ? "unresolved" : confidence)
                .resolutionSource(source)
                .build();
    }

    static String decodePurlSegment(String segment) {
        if (!StringUtils.hasText(segment)) {
            return segment;
        }
        return segment.replace("%40", "@").replace("%2F", "/").replace("%3A", ":")
                .replace("%25", "%");
    }
}
