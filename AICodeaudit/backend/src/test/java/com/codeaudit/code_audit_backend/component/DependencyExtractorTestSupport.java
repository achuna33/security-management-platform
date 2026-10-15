package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;

/**
 * 测试用 DependencyExtractor 工厂。
 */
public final class DependencyExtractorTestSupport {

    private DependencyExtractorTestSupport() {
    }

    public static DependencyExtractor createExtractor(ScaRuntimeConfig scaRuntimeConfig) {
        BazelModuleParser bazelModuleParser = new BazelModuleParser();
        MavenPomParser mavenPomParser = new MavenPomParser();
        PackageJsonParser packageJsonParser = new PackageJsonParser();
        ComposerJsonParser composerJsonParser = new ComposerJsonParser();
        JavaBuildManifestParser manifestParser = new JavaBuildManifestParser(
                mavenPomParser,
                new GradleLockParser(),
                new GradleBuildParser(mavenPomParser),
                new GradleVersionCatalogParser(),
                new IvyDependencyParser(),
                new SbtBuildParser(),
                bazelModuleParser,
                new BazelWorkspaceMavenParser(bazelModuleParser),
                new MavenLockJsonParser(),
                new SyftJsonParser(),
                new CycloneDxJsonParser());
        PolyglotManifestParser polyglot = new PolyglotManifestParser(
                new YarnLockParser(),
                new PnpmLockParser(),
                packageJsonParser,
                new RequirementsTxtParser(),
                new PoetryLockParser(),
                new PipfileLockParser(),
                new PipfileParser(),
                new PyprojectTomlParser(),
                new ComposerLockParser(),
                composerJsonParser,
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
        SyftJsonParser syftJsonParser = new SyftJsonParser();
        return new DependencyExtractor(
                manifestParser,
                new JarManifestDependencyParser(scaRuntimeConfig),
                new NpmLockParser(),
                new BunLockParser(),
                polyglot,
                packageJsonParser,
                composerJsonParser,
                new SyftCliScanner(scaRuntimeConfig, syftJsonParser),
                scaRuntimeConfig);
    }

    public static ScaRuntimeConfig defaultConfig() {
        return new ScaRuntimeConfig(
                true, true, 500, 3, false, true, true, false, true, true, true,
                false, "syft", 180);
    }
}
