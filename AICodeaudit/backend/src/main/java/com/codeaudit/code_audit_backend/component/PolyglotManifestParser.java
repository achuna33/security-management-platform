package com.codeaudit.code_audit_backend.component;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Node / Python / PHP / Go / Rust / Ruby / .NET 等多语言依赖清单路由。
 */
@Service
@RequiredArgsConstructor
public class PolyglotManifestParser {

    private final YarnLockParser yarnLockParser;
    private final PnpmLockParser pnpmLockParser;
    private final PackageJsonParser packageJsonParser;
    private final RequirementsTxtParser requirementsTxtParser;
    private final PoetryLockParser poetryLockParser;
    private final PipfileLockParser pipfileLockParser;
    private final PipfileParser pipfileParser;
    private final PyprojectTomlParser pyprojectTomlParser;
    private final ComposerLockParser composerLockParser;
    private final ComposerJsonParser composerJsonParser;
    private final GoModParser goModParser;
    private final GoSumParser goSumParser;
    private final CargoLockParser cargoLockParser;
    private final CargoTomlParser cargoTomlParser;
    private final GemfileLockParser gemfileLockParser;
    private final GemfileParser gemfileParser;
    private final NuGetLockParser nuGetLockParser;
    private final NuGetAssetsParser nuGetAssetsParser;
    private final CsProjParser csProjParser;
    private final PackagesConfigParser packagesConfigParser;
    private final PubspecLockParser pubspecLockParser;
    private final PodfileLockParser podfileLockParser;

    public List<ResolvedDependency> parse(byte[] bytes, String fileName, String relativePath) {
        return parse(bytes, fileName, relativePath, ScaExtractionContext.none());
    }

    public List<ResolvedDependency> parse(
            byte[] bytes,
            String fileName,
            String relativePath,
            ScaExtractionContext context) {
        if (bytes == null || bytes.length == 0 || !StringUtils.hasText(fileName)) {
            return Collections.emptyList();
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        String rel = relativePath != null ? relativePath.replace('\\', '/') : lower;

        if ("yarn.lock".equals(lower)) {
            return yarnLockParser.parse(bytes, rel);
        }
        if ("pnpm-lock.yaml".equals(lower)) {
            return pnpmLockParser.parse(bytes, rel);
        }
        if ("package.json".equals(lower)) {
            return packageJsonParser.parse(bytes, rel);
        }
        if (lower.startsWith("requirements") && lower.endsWith(".txt")) {
            return requirementsTxtParser.parse(bytes, rel);
        }
        if ("poetry.lock".equals(lower)) {
            return poetryLockParser.parse(bytes, rel);
        }
        if ("pipfile.lock".equals(lower)) {
            return pipfileLockParser.parse(bytes, rel);
        }
        if ("pipfile".equals(lower)) {
            return pipfileParser.parse(bytes, rel);
        }
        if ("pyproject.toml".equals(lower)) {
            return pyprojectTomlParser.parse(bytes, rel);
        }
        if ("composer.lock".equals(lower)) {
            return composerLockParser.parse(bytes, rel);
        }
        if ("composer.json".equals(lower)) {
            return composerJsonParser.parse(bytes, rel);
        }
        if ("go.mod".equals(lower)) {
            return goModParser.parse(bytes, rel);
        }
        if ("go.sum".equals(lower)) {
            return goSumParser.parse(bytes, rel);
        }
        if ("cargo.lock".equals(lower)) {
            return cargoLockParser.parse(bytes, rel);
        }
        if ("cargo.toml".equals(lower)) {
            ScaExtractionContext ctx = context != null ? context : ScaExtractionContext.none();
            return cargoTomlParser.parse(bytes, rel, ctx.getCargoWorkspace());
        }
        if ("gemfile.lock".equals(lower)) {
            return gemfileLockParser.parse(bytes, rel);
        }
        if ("gemfile".equals(lower)) {
            return gemfileParser.parse(bytes, rel);
        }
        if ("packages.lock.json".equals(lower)) {
            return nuGetLockParser.parse(bytes, rel);
        }
        if ("project.assets.json".equals(lower)) {
            return nuGetAssetsParser.parse(bytes, rel);
        }
        if ("packages.config".equals(lower)) {
            return packagesConfigParser.parse(bytes, rel);
        }
        if (lower.endsWith(".csproj")) {
            return csProjParser.parse(bytes, rel);
        }
        if ("pubspec.lock".equals(lower)) {
            return pubspecLockParser.parse(bytes, rel);
        }
        if ("podfile.lock".equals(lower)) {
            return podfileLockParser.parse(bytes, rel);
        }
        return Collections.emptyList();
    }

    public String preferredSource(String fileName) {
        if (fileName == null) {
            return "manifest";
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        if ("yarn.lock".equals(lower) || "pnpm-lock.yaml".equals(lower)
                || "poetry.lock".equals(lower) || "pipfile.lock".equals(lower)
                || "composer.lock".equals(lower) || lower.startsWith("requirements")
                || "go.mod".equals(lower) || "go.sum".equals(lower)
                || "cargo.lock".equals(lower) || "gemfile.lock".equals(lower)
                || "packages.lock.json".equals(lower) || "project.assets.json".equals(lower)
                || "packages.config".equals(lower) || "pubspec.lock".equals(lower)
                || "podfile.lock".equals(lower)) {
            return "lock";
        }
        return "manifest";
    }

    public boolean handles(String fileName) {
        if (!StringUtils.hasText(fileName)) {
            return false;
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        return "yarn.lock".equals(lower)
                || "pnpm-lock.yaml".equals(lower)
                || "package.json".equals(lower)
                || (lower.startsWith("requirements") && lower.endsWith(".txt"))
                || "poetry.lock".equals(lower)
                || "pipfile.lock".equals(lower)
                || "pipfile".equals(lower)
                || "pyproject.toml".equals(lower)
                || "composer.lock".equals(lower)
                || "composer.json".equals(lower)
                || "go.mod".equals(lower)
                || "go.sum".equals(lower)
                || "cargo.lock".equals(lower) || "cargo.toml".equals(lower)
                || "gemfile.lock".equals(lower)
                || "gemfile".equals(lower)
                || "packages.lock.json".equals(lower)
                || "project.assets.json".equals(lower)
                || "packages.config".equals(lower)
                || "pubspec.lock".equals(lower)
                || "podfile.lock".equals(lower)
                || lower.endsWith(".csproj");
    }
}
