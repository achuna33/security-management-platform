package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * "启用SCA + 拉取依赖"双开时的检测范围扩大：
 * node_modules/vendor 内清单按已安装包自身份（name+精确 version，resolutionSource=installed）进组件清单，
 * 且不再解析其依赖声明段（消除传递 range 噪声）；lock 源仍最优先。
 */
class InstalledDependencyInventoryTest {

    private final PackageJsonParser packageJsonParser = new PackageJsonParser();
    private final ComposerJsonParser composerJsonParser = new ComposerJsonParser();

    @Test
    void packageJsonSelfIdentityReadsNameAndExactVersion() {
        byte[] bytes = ("{\"name\":\"lodash\",\"version\":\"4.17.21\","
                + "\"dependencies\":{\"somelib\":\"^2.0.0\"}}")
                .getBytes(StandardCharsets.UTF_8);
        List<ResolvedDependency> deps = packageJsonParser.parseSelfIdentity(bytes, "node_modules/lodash/package.json");
        assertEquals(1, deps.size());
        assertEquals("lodash", deps.get(0).getPackageName());
        assertEquals("4.17.21", deps.get(0).getVersion());
        assertEquals("installed", deps.get(0).getResolutionSource());
        assertTrue(deps.get(0).isVersionResolved());

        // 版本缺失 / 非精确版本：不产出
        assertTrue(packageJsonParser.parseSelfIdentity(
                "{\"name\":\"x\"}".getBytes(StandardCharsets.UTF_8), "node_modules/x/package.json").isEmpty());
        assertTrue(packageJsonParser.parseSelfIdentity(
                "{\"name\":\"x\",\"version\":\"^1.0.0\"}".getBytes(StandardCharsets.UTF_8),
                "node_modules/x/package.json").isEmpty());
    }

    @Test
    void composerJsonSelfIdentityReadsNameAndExactVersion() {
        byte[] bytes = ("{\"name\":\"symfony/http-foundation\",\"version\":\"v6.3.0\","
                + "\"require\":{\"php\":\">=8.1\"}}").getBytes(StandardCharsets.UTF_8);
        List<ResolvedDependency> deps = composerJsonParser.parseSelfIdentity(
                bytes, "vendor/symfony/http-foundation/composer.json");
        assertEquals(1, deps.size());
        assertEquals("symfony/http-foundation", deps.get(0).getPackageName());
        assertEquals("v6.3.0", deps.get(0).getVersion());
        assertEquals("installed", deps.get(0).getResolutionSource());
    }

    @Test
    void extractorInventoriesInstalledPackagesFromZip(@TempDir Path tempDir) throws Exception {
        Path zip = tempDir.resolve("artifact.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            // 根清单：声明 range（无精确版本，manifest 源不产出）
            putEntry(out, "package.json",
                    "{\"name\":\"app\",\"dependencies\":{\"left-pad\":\"^1.3.0\"}}");
            // lock：foo 1.2.3（lock 源）
            putEntry(out, "package-lock.json",
                    "{\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"app\"},"
                            + "\"node_modules/foo\":{\"version\":\"1.2.3\"}}}");
            // 已安装包：自身份 + 声明段（声明段不应产出）
            putEntry(out, "node_modules/lodash/package.json",
                    "{\"name\":\"lodash\",\"version\":\"4.17.21\","
                            + "\"dependencies\":{\"ansi\":\"^3.0.0\"}}");
            putEntry(out, "node_modules/@scope/util/package.json",
                    "{\"name\":\"@scope/util\",\"version\":\"2.0.1\"}");
            putEntry(out, "vendor/symfony/http-foundation/composer.json",
                    "{\"name\":\"symfony/http-foundation\",\"version\":\"v6.3.0\"}");
        }

        ScaRuntimeConfig config = DependencyExtractorTestSupport.defaultConfig();
        DependencyExtractor extractor = DependencyExtractorTestSupport.createExtractor(config);
        List<ResolvedDependency> deps = extractor.extract(zip).getDependencies();

        Optional<ResolvedDependency> lodash = find(deps, "lodash");
        assertTrue(lodash.isPresent(), "node_modules 已安装包应进清单: " + deps);
        assertEquals("4.17.21", lodash.get().getVersion());
        assertEquals("installed", lodash.get().getResolutionSource());

        Optional<ResolvedDependency> scoped = find(deps, "@scope/util");
        assertTrue(scoped.isPresent(), "scoped 包应进清单");
        assertEquals("installed", scoped.get().getResolutionSource());

        Optional<ResolvedDependency> symfony = find(deps, "symfony/http-foundation");
        assertTrue(symfony.isPresent(), "vendor 已安装包应进清单");
        assertEquals("v6.3.0", symfony.get().getVersion());
        assertEquals("installed", symfony.get().getResolutionSource());

        Optional<ResolvedDependency> foo = find(deps, "foo");
        assertTrue(foo.isPresent(), "lock 组件仍在");
        assertEquals("lock", foo.get().getResolutionSource());

        // 声明 range 的依赖声明段不再产出（无噪声）
        assertFalse(find(deps, "ansi").isPresent(), "已安装包的声明段不产出 range 噪声");
    }

    @Test
    void lockOutranksInstalledOnConflict(@TempDir Path tempDir) throws Exception {
        Path zip = tempDir.resolve("artifact.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            putEntry(out, "package-lock.json",
                    "{\"lockfileVersion\":3,\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}");
            putEntry(out, "node_modules/lodash/package.json",
                    "{\"name\":\"lodash\",\"version\":\"4.17.21\"}");
        }
        DependencyExtractor extractor = DependencyExtractorTestSupport.createExtractor(
                DependencyExtractorTestSupport.defaultConfig());
        List<ResolvedDependency> deps = extractor.extract(zip).getDependencies();

        Optional<ResolvedDependency> lodash = find(deps, "lodash");
        assertTrue(lodash.isPresent());
        // lock 是完整解析树，版本冲突时优先
        assertEquals("lock", lodash.get().getResolutionSource());
        assertEquals("4.17.20", lodash.get().getVersion());
    }

    @Test
    void pathMatcherUsesSegmentMatching() {
        assertTrue(ScaInstalledPathMatcher.isNodeModulesPath("node_modules/foo/package.json"));
        assertTrue(ScaInstalledPathMatcher.isNodeModulesPath("web/node_modules/a/node_modules/b/package.json"));
        assertTrue(ScaInstalledPathMatcher.isVendorPath("vendor/symfony/http-foundation/composer.json"));
        assertFalse(ScaInstalledPathMatcher.isNodeModulesPath("src/node_modules-backup/package.json"));
        assertFalse(ScaInstalledPathMatcher.isVendorPath("myvendor/lib/composer.json"));
        assertFalse(ScaInstalledPathMatcher.isVendorPath("vendor-config/composer.json"));
    }

    private static void putEntry(ZipOutputStream out, String name, String content) throws Exception {
        out.putNextEntry(new ZipEntry(name));
        out.write(content.getBytes(StandardCharsets.UTF_8));
        out.closeEntry();
    }

    private static Optional<ResolvedDependency> find(List<ResolvedDependency> deps, String name) {
        return deps.stream().filter(d -> name.equals(d.getPackageName())).findFirst();
    }
}
