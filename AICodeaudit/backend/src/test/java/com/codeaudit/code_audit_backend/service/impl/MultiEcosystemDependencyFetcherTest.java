package com.codeaudit.code_audit_backend.service.impl;

import org.junit.jupiter.api.Test;
import java.util.List;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 编排器清单目录扫描：根目录 + 含清单的 depth-1 子目录（zip 外层包裹/monorepo），上限 10。
 */
class MultiEcosystemDependencyFetcherTest {

    /** 假拉取器：按指定清单文件名探测，pull 时记录调用目录。 */
    private static final class RecordingPuller implements DependencyPuller {
        private final String manifest;
        private final List<Path> pulledDirs = new ArrayList<Path>();

        private RecordingPuller(String manifest) {
            this.manifest = manifest;
        }

        @Override
        public String ecosystem() {
            return manifest;
        }

        @Override
        public boolean applies(Path sourceDir) {
            return Files.isRegularFile(sourceDir.resolve(manifest));
        }

        @Override
        public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> pull(Path sourceDir, Path cacheRoot) {
            pulledDirs.add(sourceDir);
            return java.util.Collections.emptyList();
        }
    }

    @Test
    void collectsRootAndDepthOneManifestDirs(@TempDir Path dir) throws IOException {
        RecordingPuller puller = new RecordingPuller("pom.xml");
        MultiEcosystemDependencyFetcher fetcher = new MultiEcosystemDependencyFetcher(
                java.util.Collections.singletonList((DependencyPuller) puller));

        // 根目录 + backend 子目录有 pom；frontend 子目录无 pom（package.json 不适用本拉取器）
        Files.write(dir.resolve("pom.xml"), "<project/>".getBytes("UTF-8"));
        Files.createDirectories(dir.resolve("backend"));
        Files.write(dir.resolve("backend").resolve("pom.xml"), "<project/>".getBytes("UTF-8"));
        Files.createDirectories(dir.resolve("frontend"));
        Files.write(dir.resolve("frontend").resolve("package.json"), "{}".getBytes("UTF-8"));

        List<Path> dirs = fetcher.manifestDirs(dir);
        assertEquals(2, dirs.size());
        assertTrue(dirs.contains(dir));
        assertTrue(dirs.contains(dir.resolve("backend")));

        fetcher.fetchDependencies(dir, null);
        assertEquals(2, puller.pulledDirs.size());
    }

    @Test
    void wrappedSingleSubprojectIsPickedUp(@TempDir Path dir) throws IOException {
        // zip 常见形态：外层只有一个工程目录
        RecordingPuller puller = new RecordingPuller("go.mod");
        MultiEcosystemDependencyFetcher fetcher = new MultiEcosystemDependencyFetcher(
                java.util.Collections.singletonList((DependencyPuller) puller));
        Path project = dir.resolve("server");
        Files.createDirectories(project);
        Files.write(project.resolve("go.mod"), "module x".getBytes("UTF-8"));

        List<Path> dirs = fetcher.manifestDirs(dir);
        assertEquals(1, dirs.size());
        assertEquals(project, dirs.get(0));
    }

    @Test
    void noManifestAnywhereMeansNoDirs(@TempDir Path dir) throws IOException {
        RecordingPuller puller = new RecordingPuller("package.json");
        MultiEcosystemDependencyFetcher fetcher = new MultiEcosystemDependencyFetcher(
                java.util.Collections.singletonList((DependencyPuller) puller));
        Files.write(dir.resolve("README.md"), "x".getBytes("UTF-8"));

        assertEquals(0, fetcher.manifestDirs(dir).size());
        // 不抛异常、不执行任何拉取
        fetcher.fetchDependencies(dir, null);
        assertEquals(0, puller.pulledDirs.size());
    }

    @Test
    void depthOneDirCountIsCapped(@TempDir Path dir) throws IOException {
        RecordingPuller puller = new RecordingPuller("composer.json");
        MultiEcosystemDependencyFetcher fetcher = new MultiEcosystemDependencyFetcher(
                java.util.Collections.singletonList((DependencyPuller) puller));
        for (int i = 0; i < MultiEcosystemDependencyFetcher.MAX_MANIFEST_DIRS + 5; i++) {
            Path sub = dir.resolve(String.format("svc-%02d", i));
            Files.createDirectories(sub);
            Files.write(sub.resolve("composer.json"), "{}".getBytes("UTF-8"));
        }
        assertEquals(MultiEcosystemDependencyFetcher.MAX_MANIFEST_DIRS,
                fetcher.manifestDirs(dir).size());
    }
}
