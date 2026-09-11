package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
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
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class GitSourceServiceImplTest {

    @Mock
    private CredentialRepository credentialRepository;
    @Mock
    private FileInfoService fileInfoService;

    @Test
    void reusesPackageWhenRemoteCommitIsUnchangedAndUpdatesAfterNewCommit(@TempDir Path tempDir)
            throws Exception {
        Path remoteRepository = tempDir.resolve("remote.git");
        Path workingRepository = tempDir.resolve("working");
        initializeRemoteRepository(remoteRepository, workingRepository);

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
                credentialRepository, fileInfoService, new com.codeaudit.common.artifact.LocalArtifactStore(uploadRoot));
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadRoot.toString());
        ReflectionTestUtils.setField(service, "maxSourceSizeMb", 64L);
        ReflectionTestUtils.setField(service, "maxZipSizeMb", 64L);
        ReflectionTestUtils.setField(service, "commandTimeoutSeconds", 60L);

        String firstPackage = service.fetchAndPackage(41L, remoteRepository.toString(), "main", null);
        Path firstPackagePath = uploadRoot.resolve(firstPackage);
        assertTrue(Files.isRegularFile(firstPackagePath));
        assertEquals("version-one\n", readZipEntry(firstPackagePath, "source.txt"));

        String unchangedPackage = service.fetchAndPackage(41L, remoteRepository.toString(), "main", null);
        assertEquals(firstPackage, unchangedPackage);
        verify(fileInfoService, times(1)).saveFileInfo(any(FileInfo.class));

        commitAndPush(workingRepository, "version-two", "second commit");
        String updatedPackage = service.fetchAndPackage(41L, remoteRepository.toString(), "main", null);

        assertNotEquals(firstPackage, updatedPackage);
        assertFalse(Files.exists(firstPackagePath));
        assertEquals("version-two\n", readZipEntry(uploadRoot.resolve(updatedPackage), "source.txt"));
        verify(fileInfoService, times(2)).saveFileInfo(any(FileInfo.class));
        assertTrue(Files.isDirectory(uploadRoot.resolve(".git-source-cache/41/repo/.git")));
        assertFalse(Files.exists(uploadRoot.resolve(".git-source-cache/41/repo/source.txt")));
    }

    private void initializeRemoteRepository(Path remoteRepository, Path workingRepository) throws Exception {
        runGit(remoteRepository.getParent(), "init", "--bare", remoteRepository.toString());
        runGit(workingRepository.getParent(), "init", workingRepository.toString());
        runGit(workingRepository, "config", "user.name", "Code Audit Test");
        runGit(workingRepository, "config", "user.email", "code-audit-test@example.com");
        runGit(workingRepository, "checkout", "-b", "main");
        commitAndPushInitial(workingRepository, remoteRepository);
    }

    private void commitAndPushInitial(Path workingRepository, Path remoteRepository) throws Exception {
        Files.write(workingRepository.resolve("source.txt"), Arrays.asList("version-one"), StandardCharsets.UTF_8);
        runGit(workingRepository, "add", "source.txt");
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
