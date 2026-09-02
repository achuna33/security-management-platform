package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PolyglotScaExtractionTest {

    private final PolyglotManifestParser parser = new PolyglotManifestParser(
            new YarnLockParser(),
            new PnpmLockParser(),
            new PackageJsonParser(),
            new RequirementsTxtParser(),
            new PoetryLockParser(),
            new PipfileLockParser(),
            new PipfileParser(),
            new PyprojectTomlParser(),
            new ComposerLockParser(),
            new ComposerJsonParser(),
            new GoModParser(),
            new GoSumParser(),
            new CargoLockParser(),
            new CargoTomlParser(),
            new GemfileLockParser(),
            new GemfileParser(),
            new NuGetLockParser(),
            new NuGetAssetsParser(),
            new CsProjParser(),
            new PackagesConfigParser(),
            new PubspecLockParser(),
            new PodfileLockParser());

    @Test
    void yarnLock_extractsPackage() {
        String lock = "lodash@^4.17.20:\n  version \"4.17.21\"\n";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "yarn.lock", "yarn.lock");
        assertEquals(1, deps.size());
        assertEquals("lodash", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.NPM, deps.get(0).getEcosystem());
    }

    @Test
    void requirementsTxt_extractsPinnedVersion() {
        String req = "requests==2.28.1\nDjango>=4.0\n";
        List<ResolvedDependency> deps = parser.parse(
                req.getBytes(StandardCharsets.UTF_8), "requirements.txt", "requirements.txt");
        assertEquals(1, deps.size());
        assertEquals("requests", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.PYPI, deps.get(0).getEcosystem());
    }

    @Test
    void composerLock_extractsVendorPackage() {
        String lock = "{"
                + "\"packages\":[{\"name\":\"symfony/http-foundation\",\"version\":\"v6.3.0\"}],"
                + "\"packages-dev\":[]"
                + "}";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "composer.lock", "composer.lock");
        assertEquals(1, deps.size());
        assertEquals("symfony/http-foundation", deps.get(0).getPackageName());
        assertEquals("6.3.0", deps.get(0).getVersion());
    }

    @Test
    void cargoLock_extractsCrate() {
        String lock = "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.193\"\n";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "Cargo.lock", "Cargo.lock");
        assertEquals(1, deps.size());
        assertEquals("serde", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.CRATES_IO, deps.get(0).getEcosystem());
    }

    @Test
    void gemfileLock_extractsGem() {
        String lock = "GEM\n  specs:\n    rails (7.0.8)\n";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "Gemfile.lock", "Gemfile.lock");
        assertEquals(1, deps.size());
        assertEquals("rails", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.RUBYGEMS, deps.get(0).getEcosystem());
    }

    @Test
    void nuGetLock_extractsPackage() {
        String lock = "{"
                + "\"version\": 2,"
                + "\"dependencies\": {"
                + "  \"net6.0\": {"
                + "    \"Newtonsoft.Json\": {"
                + "      \"type\": \"Direct\","
                + "      \"resolved\": \"13.0.3\""
                + "    }"
                + "  }"
                + "}"
                + "}";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "packages.lock.json", "packages.lock.json");
        assertEquals(1, deps.size());
        assertEquals("Newtonsoft.Json", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.NUGET, deps.get(0).getEcosystem());
    }

    @Test
    void pyprojectToml_extractsPinnedDependency() {
        String toml = "[project]\nname = \"demo\"\n\n[project.dependencies]\n"
                + "requests = \"2.28.1\"\n";
        List<ResolvedDependency> deps = parser.parse(
                toml.getBytes(StandardCharsets.UTF_8), "pyproject.toml", "pyproject.toml");
        assertEquals(1, deps.size());
        assertEquals("requests", deps.get(0).getPackageName());
    }

    @Test
    void purl_parsesCargoGemNuget() {
        ResolvedDependency cargo = PurlCoordinateParser.fromPurl("pkg:cargo/serde@1.0.193", "test");
        assertNotNull(cargo);
        assertEquals(EcosystemNormalizer.CRATES_IO, cargo.getEcosystem());

        ResolvedDependency gem = PurlCoordinateParser.fromPurl("pkg:gem/rails@7.0.8", "test");
        assertEquals(EcosystemNormalizer.RUBYGEMS, gem.getEcosystem());

        ResolvedDependency nuget = PurlCoordinateParser.fromPurl("pkg:nuget/Newtonsoft.Json@13.0.3", "test");
        assertEquals(EcosystemNormalizer.NUGET, nuget.getEcosystem());
    }

    @Test
    void goSum_extractsModules() {
        String sum = "github.com/gin-gonic/gin v1.9.1 h1:abc\n"
                + "github.com/gin-gonic/gin v1.9.1/go.mod h1:def\n";
        List<ResolvedDependency> deps = parser.parse(
                sum.getBytes(StandardCharsets.UTF_8), "go.sum", "go.sum");
        assertEquals(1, deps.size());
        assertEquals(EcosystemNormalizer.GO, deps.get(0).getEcosystem());
    }

    @Test
    void goMod_appliesReplaceVersionToOriginalModule() {
        String mod = "module example.com/app\n\n"
                + "require (\n"
                + "  github.com/example/lib v1.2.0\n"
                + "  github.com/local/only v0.1.0\n"
                + "  github.com/versioned/lib v1.4.0\n"
                + ")\n\n"
                + "replace (\n"
                + "  github.com/example/lib => github.com/example/lib v1.2.3\n"
                + "  github.com/local/only => ../local/only\n"
                + "  github.com/versioned/lib v1.2.0 => github.com/versioned/lib v1.2.5\n"
                + ")\n";

        List<ResolvedDependency> deps = parser.parse(
                mod.getBytes(StandardCharsets.UTF_8), "go.mod", "go.mod");

        ResolvedDependency replaced = deps.stream()
                .filter(dep -> "github.com/example/lib".equals(dep.getPackageName()))
                .findFirst()
                .orElse(null);
        ResolvedDependency localOnly = deps.stream()
                .filter(dep -> "github.com/local/only".equals(dep.getPackageName()))
                .findFirst()
                .orElse(null);
        ResolvedDependency versioned = deps.stream()
                .filter(dep -> "github.com/versioned/lib".equals(dep.getPackageName()))
                .findFirst()
                .orElse(null);

        assertNotNull(replaced);
        assertEquals(EcosystemNormalizer.GO, replaced.getEcosystem());
        assertEquals("v1.2.3", replaced.getVersion());
        assertNotNull(localOnly);
        assertEquals("v0.1.0", localOnly.getVersion());
        assertNotNull(versioned);
        assertEquals("v1.4.0", versioned.getVersion());
    }

    @Test
    void gemfile_extractsExactVersion() {
        String gemfile = "source 'https://rubygems.org'\n\ngem 'sinatra', '3.0.0'\n";
        List<ResolvedDependency> deps = parser.parse(
                gemfile.getBytes(StandardCharsets.UTF_8), "Gemfile", "Gemfile");
        assertEquals(1, deps.size());
        assertEquals("sinatra", deps.get(0).getPackageName());
    }

    @Test
    void csproj_extractsPackageReference() {
        String csproj = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                + "<Project><ItemGroup>"
                + "<PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />"
                + "</ItemGroup></Project>";
        List<ResolvedDependency> deps = parser.parse(
                csproj.getBytes(StandardCharsets.UTF_8), "App.csproj", "App.csproj");
        assertEquals(1, deps.size());
        assertEquals("Newtonsoft.Json", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.NUGET, deps.get(0).getEcosystem());
    }

    @Test
    void packagesConfig_extractsPackage() {
        String config = "<?xml version=\"1.0\"?><packages>"
                + "<package id=\"Newtonsoft.Json\" version=\"13.0.3\" targetFramework=\"net472\" />"
                + "</packages>";
        List<ResolvedDependency> deps = parser.parse(
                config.getBytes(StandardCharsets.UTF_8), "packages.config", "packages.config");
        assertEquals(1, deps.size());
        assertEquals("13.0.3", deps.get(0).getVersion());
    }

    @Test
    void pipfile_extractsPinnedPackage() {
        String pipfile = "[[source]]\nurl = \"https://pypi.org/simple\"\n\n[packages]\nrequests = \"==2.28.1\"\n";
        List<ResolvedDependency> deps = parser.parse(
                pipfile.getBytes(StandardCharsets.UTF_8), "Pipfile", "Pipfile");
        assertEquals(1, deps.size());
        assertEquals("requests", deps.get(0).getPackageName());
    }

    @Test
    void yarnBerryLock_extractsPackage() {
        String lock = "__metadata:\n  version: 6\n\n"
                + "\"lodash@npm:^4.17.20\":\n"
                + "  version: 4.17.21\n"
                + "  resolution: \"lodash@npm:4.17.21\"\n";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "yarn.lock", "yarn.lock");
        assertEquals(1, deps.size());
        assertEquals("lodash", deps.get(0).getPackageName());
        assertEquals("4.17.21", deps.get(0).getVersion());
    }

    @Test
    void nuGetAssets_extractsLibraries() {
        String assets = "{"
                + "\"libraries\": {"
                + "  \"Newtonsoft.Json/13.0.3\": { \"type\": \"package\" }"
                + "}"
                + "}";
        List<ResolvedDependency> deps = parser.parse(
                assets.getBytes(StandardCharsets.UTF_8), "project.assets.json", "obj/project.assets.json");
        assertEquals(1, deps.size());
        assertEquals("Newtonsoft.Json", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.NUGET, deps.get(0).getEcosystem());
    }

    @Test
    void pubspecLock_extractsPackage() {
        String lock = "packages:\n"
                + "  provider:\n"
                + "    dependency: \"direct dev\"\n"
                + "    source: hosted\n"
                + "    version: \"6.1.1\"\n";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "pubspec.lock", "pubspec.lock");
        assertEquals(1, deps.size());
        assertEquals("provider", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.PUB, deps.get(0).getEcosystem());
        assertEquals("dev", deps.get(0).getScope());
    }

    @Test
    void podfileLock_extractsPod() {
        String lock = "PODS:\n  - SDWebImage (5.15.5)\nDEPENDENCIES:\n";
        List<ResolvedDependency> deps = parser.parse(
                lock.getBytes(StandardCharsets.UTF_8), "Podfile.lock", "ios/Podfile.lock");
        assertEquals(1, deps.size());
        assertEquals("SDWebImage", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.COCOAPODS, deps.get(0).getEcosystem());
    }

    @Test
    void cargoToml_extractsTableDependency() {
        String toml = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n"
                + "[dependencies]\nserde = { version = \"1.0.193\", features = [\"derive\"] }\n";
        List<ResolvedDependency> deps = parser.parse(
                toml.getBytes(StandardCharsets.UTF_8), "Cargo.toml", "Cargo.toml");
        assertEquals(1, deps.size());
        assertEquals("serde", deps.get(0).getPackageName());
        assertEquals("1.0.193", deps.get(0).getVersion());
    }

    @Test
    void cargoToml_extractsPinnedDependency() {
        String toml = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n"
                + "[dependencies]\nserde = \"1.0.193\"\n";
        List<ResolvedDependency> deps = parser.parse(
                toml.getBytes(StandardCharsets.UTF_8), "Cargo.toml", "Cargo.toml");
        assertEquals(1, deps.size());
        assertEquals("serde", deps.get(0).getPackageName());
        assertEquals(EcosystemNormalizer.CRATES_IO, deps.get(0).getEcosystem());
    }

    @Test
    void goMod_extractsRequire() {
        String mod = "module example.com/app\n\nrequire github.com/gin-gonic/gin v1.9.1\n";
        List<ResolvedDependency> deps = parser.parse(
                mod.getBytes(StandardCharsets.UTF_8), "go.mod", "go.mod");
        assertEquals(1, deps.size());
        assertTrue(deps.get(0).getPackageName().contains("gin-gonic/gin"));
    }
}
