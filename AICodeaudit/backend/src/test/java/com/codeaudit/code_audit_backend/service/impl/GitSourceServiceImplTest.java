package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.GitSourceService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class GitSourceServiceImplTest {

    @Mock
    private CredentialRepository credentialRepository;
    @Mock
    private FileInfoService fileInfoService;
    @Mock
    private MultiEcosystemDependencyFetcher dependencyFetcher;
    @Mock
    private ScaRuntimeConfig scaRuntimeConfig;

    @Test
    void reusesPackageWhenRemoteCommitIsUnchangedAndUpdatesAfterNewCommit(@TempDir Path tempDir)
            throws Exception {
        Path remoteRepository = tempDir.resolve("remote.git");
        Path workingRepository = tempDir.resolve("working");
        initializeRemoteRepository(remoteRepository, workingRepository, false);

        AtomicReference<FileInfo> storedFileInfo = new AtomicReference<FileInfo>();
        when(fileInfoService.getFileInfoByProjectId(41L))
                .thenAnswer(invocation -> Optional.ofNullable(storedFileInfo.get()));
        when(fileInfoService.saveFileInfo(any(FileInfo.class))).thenAnswer(invocation -> {
            FileInfo saved = invocation.getArgument(0);
            storedFileInfo.set(saved);
            return saved;
        });

        Path uploadRoot = tempDir.resolve("uploads");
        GitSourceServiceImpl service = new GitSourceServiceImpl(
                credentialRepository, fileInfoService,
                new com.codeaudit.common.artifact.LocalArtifactStore(uploadRoot), dependencyFetcher);
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadRoot.toString());
        ReflectionTestUtils.setField(service, "maxSourceSizeMb", 64L);
        ReflectionTestUtils.setField(service, "maxZipSizeMb", 64L);
        ReflectionTestUtils.setField(service, "commandTimeoutSeconds", 60L);

        String firstPackage = service.fetchAndPackage(41L, remoteRepository.toString(), "main", null, false, false).getPackageFilename();
        Path firstPackagePath = uploadRoot.resolve(firstPackage);
        assertTrue(Files.isRegularFile(firstPackagePath));
        assertEquals("version-one\n", readZipEntry(firstPackagePath, "source.txt"));

        String unchangedPackage = service.fetchAndPackage(41L, remoteRepository.toString(), "main", null, false, false).getPackageFilename();
        assertEquals(firstPackage, unchangedPackage);
        verify(fileInfoService, times(1)).saveFileInfo(any(FileInfo.class));

        commitAndPush(workingRepository, "version-two", "second commit");
        String updatedPackage = service.fetchAndPackage(41L, remoteRepository.toString(), "main", null, false, false).getPackageFilename();

        assertNotEquals(firstPackage, updatedPackage);
        assertFalse(Files.exists(firstPackagePath));
        assertEquals("version-two\n", readZipEntry(uploadRoot.resolve(updatedPackage), "source.txt"));
        verify(fileInfoService, times(2)).saveFileInfo(any(FileInfo.class));
        assertTrue(Files.isDirectory(uploadRoot.resolve(".git-source-cache/41/repo/.git")));
        assertFalse(Files.exists(uploadRoot.resolve(".git-source-cache/41/repo/source.txt")));
        // 开关关闭时不应触发依赖拉取
        verify(dependencyFetcher, never()).fetchDependencies(any(), any());
    }

    @Test
    void fetchDependenciesFlagDownloadsIntoPackageAndFlagFlipRepackages(@TempDir Path tempDir)
            throws Exception {
        Path remoteRepository = tempDir.resolve("remote-mvn.git");
        Path workingRepository = tempDir.resolve("working-mvn");
        initializeRemoteRepository(remoteRepository, workingRepository, true);

        AtomicReference<FileInfo> storedFileInfo = new AtomicReference<FileInfo>();
        when(fileInfoService.getFileInfoByProjectId(43L))
                .thenAnswer(invocation -> Optional.ofNullable(storedFileInfo.get()));
        when(fileInfoService.saveFileInfo(any(FileInfo.class))).thenAnswer(invocation -> {
            FileInfo saved = invocation.getArgument(0);
            storedFileInfo.set(saved);
            return saved;
        });

        // 桩 mvn：在工程目录下模拟 copy-dependencies 产物
        Path stubMvn = tempDir.resolve("stub-mvn.sh");
        Files.write(stubMvn, Arrays.asList(
                "#!/bin/sh",
                "mkdir -p target/dependency",
                "echo stub-dependency > target/dependency/dep-marker.txt"), StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(stubMvn, PosixFilePermissions.fromString("rwxr-xr-x"));
        when(scaRuntimeConfig.isNexusEnabled()).thenReturn(false);
        MavenDependencyFetcher mavenPuller = new MavenDependencyFetcher(scaRuntimeConfig);
        ReflectionTestUtils.setField(mavenPuller, "mavenBinary", stubMvn.toString());
        ReflectionTestUtils.setField(mavenPuller, "timeoutSeconds", 60L);
        MultiEcosystemDependencyFetcher fetcher =
                new MultiEcosystemDependencyFetcher(java.util.Collections.singletonList(mavenPuller));

        Path uploadRoot = tempDir.resolve("uploads");
        GitSourceServiceImpl service = new GitSourceServiceImpl(
                credentialRepository, fileInfoService,
                new com.codeaudit.common.artifact.LocalArtifactStore(uploadRoot), fetcher);
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadRoot.toString());
        ReflectionTestUtils.setField(service, "maxSourceSizeMb", 64L);
        ReflectionTestUtils.setField(service, "maxZipSizeMb", 64L);
        ReflectionTestUtils.setField(service, "commandTimeoutSeconds", 60L);

        String withDeps = service.fetchAndPackage(43L, remoteRepository.toString(), "main", null, true, false).getPackageFilename();
        Path withDepsPath = uploadRoot.resolve(withDeps);
        assertEquals("stub-dependency\n",
                readZipEntry(withDepsPath, "target/dependency/dep-marker.txt"));

        // 提交与开关均未变化：复用缓存包
        String reused = service.fetchAndPackage(43L, remoteRepository.toString(), "main", null, true, false).getPackageFilename();
        assertEquals(withDeps, reused);
        verify(fileInfoService, times(1)).saveFileInfo(any(FileInfo.class));

        // 开关翻转：sourceKey 变化强制重新打包，新包不再包含依赖
        String withoutDeps = service.fetchAndPackage(43L, remoteRepository.toString(), "main", null, false, false).getPackageFilename();
        assertNotEquals(withDeps, withoutDeps);
        assertFalse(Files.exists(withDepsPath));
        assertFalse(zipContainsEntry(uploadRoot.resolve(withoutDeps), "target/dependency/dep-marker.txt"));
        verify(fileInfoService, times(2)).saveFileInfo(any(FileInfo.class));
    }

    @Test
    void repackageFromLocalCacheWorksWithoutRemoteAndFailsWhenCacheMissing(@TempDir Path tempDir)
            throws Exception {
        Path remoteRepository = tempDir.resolve("remote-localcache.git");
        Path workingRepository = tempDir.resolve("working-localcache");
        initializeRemoteRepository(remoteRepository, workingRepository, false);

        AtomicReference<FileInfo> storedFileInfo = new AtomicReference<FileInfo>();
        when(fileInfoService.getFileInfoByProjectId(45L))
                .thenAnswer(invocation -> Optional.ofNullable(storedFileInfo.get()));
        when(fileInfoService.saveFileInfo(any(FileInfo.class))).thenAnswer(invocation -> {
            FileInfo saved = invocation.getArgument(0);
            storedFileInfo.set(saved);
            return saved;
        });

        Path uploadRoot = tempDir.resolve("uploads");
        GitSourceServiceImpl service = new GitSourceServiceImpl(
                credentialRepository, fileInfoService,
                new com.codeaudit.common.artifact.LocalArtifactStore(uploadRoot), dependencyFetcher);
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadRoot.toString());
        ReflectionTestUtils.setField(service, "maxSourceSizeMb", 64L);
        ReflectionTestUtils.setField(service, "maxZipSizeMb", 64L);
        ReflectionTestUtils.setField(service, "commandTimeoutSeconds", 60L);

        String firstPackage = service.fetchAndPackage(45L, remoteRepository.toString(), "main", null, false, false)
                .getPackageFilename();

        // 删除远程仓库：本地缓存重打包必须完全不依赖远程（无多余 git fetch 的核心契约）
        deleteRecursively(remoteRepository);

        String repackaged = service.repackageFromLocalCache(45L, remoteRepository.toString(), "main", false)
                .getPackageFilename();
        assertNotEquals(firstPackage, repackaged);
        assertFalse(Files.exists(uploadRoot.resolve(firstPackage)));
        assertEquals("version-one\n", readZipEntry(uploadRoot.resolve(repackaged), "source.txt"));
        verify(dependencyFetcher, never()).fetchDependencies(any(), any());

        // 无缓存项目：抛 LocalCacheUnavailableException，由调用方回退远程拉取
        assertThrows(GitSourceService.LocalCacheUnavailableException.class,
                () -> service.repackageFromLocalCache(46L, remoteRepository.toString(), "main", false));
    }

    private void deleteRecursively(Path path) throws IOException {
        if (!Files.exists(path)) {
            return;
        }
        try (java.util.stream.Stream<Path> stream = Files.walk(path)) {
            stream.sorted((a, b) -> b.getNameCount() - a.getNameCount()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        }
    }

    private void initializeRemoteRepository(Path remoteRepository, Path workingRepository, boolean withPom)
            throws Exception {
        runGit(remoteRepository.getParent(), "init", "--bare", remoteRepository.toString());
        runGit(workingRepository.getParent(), "init", workingRepository.toString());
        runGit(workingRepository, "config", "user.name", "Code Audit Test");
        runGit(workingRepository, "config", "user.email", "code-audit-test@example.com");
        runGit(workingRepository, "checkout", "-b", "main");
        commitAndPushInitial(workingRepository, remoteRepository, withPom);
    }

    private void commitAndPushInitial(Path workingRepository, Path remoteRepository, boolean withPom)
            throws Exception {
        Files.write(workingRepository.resolve("source.txt"), Arrays.asList("version-one"), StandardCharsets.UTF_8);
        if (withPom) {
            Files.write(workingRepository.resolve("pom.xml"),
                    Arrays.asList("<?xml version=\"1.0\"?>", "<project>",
                            "  <modelVersion>4.0.0</modelVersion>",
                            "  <groupId>com.example</groupId>",
                            "  <artifactId>stub</artifactId>",
                            "  <version>1.0.0</version>",
                            "</project>"), StandardCharsets.UTF_8);
        }
        runGit(workingRepository, "add", "-A");
        runGit(workingRepository, "-c", "commit.gpgsign=false", "commit", "-m", "initial commit");
        runGit(workingRepository, "remote", "add", "origin", remoteRepository.toString());
        runGit(workingRepository, "push", "-u", "origin", "main");
    }

    private void commitAndPush(Path workingRepository, String content, String message) throws Exception {
        Files.write(workingRepository.resolve("source.txt"), Arrays.asList(content), StandardCharsets.UTF_8);
        runGit(workingRepository, "add", "source.txt");
        runGit(workingRepository, "-c", "commit.gpgsign=false", "commit", "-m", message);
        runGit(workingRepository, "push", "origin", "main");
    }

    private boolean zipContainsEntry(Path zipPath, String expectedEntry) throws IOException {
        try (ZipInputStream input = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                if (expectedEntry.equals(entry.getName())) {
                    return true;
                }
            }
        }
        return false;
    }

    private String readZipEntry(Path zipPath, String expectedEntry) throws IOException {
        try (ZipInputStream input = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                if (expectedEntry.equals(entry.getName())) {
                    return readText(input);
                }
            }
        }
        throw new AssertionError("Missing zip entry: " + expectedEntry);
    }

    private String readText(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[1024];
        int read;
        while ((read = input.read(buffer)) != -1) {
            output.write(buffer, 0, read);
        }
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }

    private void runGit(Path workingDirectory, String... args) throws Exception {
        java.util.List<String> command = new java.util.ArrayList<String>();
        command.add("git");
        command.addAll(Arrays.asList(args));
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.directory(workingDirectory.toFile());
        builder.redirectErrorStream(true);
        Process process = builder.start();
        String output = readText(process.getInputStream());
        assertTrue(process.waitFor(30, TimeUnit.SECONDS), "Git command timed out: " + command);
        assertEquals(0, process.exitValue(), "Git command failed: " + command + "\n" + output);
    }
}
