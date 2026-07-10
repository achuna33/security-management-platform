package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.GitSourceService;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

@Service
@RequiredArgsConstructor
public class GitSourceServiceImpl implements GitSourceService {

    private static final long COMMAND_TIMEOUT_SECONDS = 60;

    private final CredentialRepository credentialRepository;
    private final FileInfoService fileInfoService;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    @Override
    public String fetchAndPackage(Long projectId, String gitUrl, String gitBranch, Long credentialId) {
        if (projectId == null) {
            throw new IllegalArgumentException("项目ID不能为空");
        }
        if (!StringUtils.hasText(gitUrl)) {
            throw new IllegalArgumentException("Git仓库地址不能为空");
        }
        String branch = StringUtils.hasText(gitBranch) ? gitBranch.trim() : "main";
        String rawUrl = gitUrl.trim();
        String authUrl = rawUrl;
        if (credentialId != null) {
            Credential credential = credentialRepository.findById(credentialId)
                    .orElseThrow(() -> new IllegalArgumentException("凭证不存在"));
            authUrl = buildAuthUrl(rawUrl, credential);
        }

        Path tempRoot = null;
        try {
            tempRoot = Files.createTempDirectory("git-source-");
            Path sourceDir = tempRoot.resolve("repo");
            boolean cloned = false;
            if (StringUtils.hasText(branch)) {
                try {
                    runCommand(tempRoot, "git", "clone", "--depth", "1", "--single-branch",
                            "--branch", branch, authUrl, sourceDir.toString());
                    cloned = true;
                } catch (IllegalStateException ex) {
                    // Branch may not exist (main/master mismatch), fallback to remote default branch.
                    if (branchNotFound(ex.getMessage())) {
                        runCommand(tempRoot, "git", "clone", "--depth", "1", authUrl, sourceDir.toString());
                        cloned = true;
                    } else {
                        throw ex;
                    }
                }
            }
            if (!cloned) {
                runCommand(tempRoot, "git", "clone", "--depth", "1", authUrl, sourceDir.toString());
            }

            Path uploadDir = Paths.get(uploadFilePath);
            Files.createDirectories(uploadDir);

            String uuid = UUID.randomUUID().toString();
            String packageFilename = uuid + ".zip";
            Path zipPath = uploadDir.resolve(packageFilename);
            zipDirectory(sourceDir, zipPath);

            upsertFileInfo(projectId, uuid, packageFilename, zipPath, rawUrl, branch);
            return packageFilename;
        } catch (IOException e) {
            throw new IllegalStateException("Git拉取并打包失败: " + e.getMessage(), e);
        } finally {
            if (tempRoot != null) {
                deleteRecursively(tempRoot);
            }
        }
    }

    @Override
    public List<String> listRemoteBranches(String gitUrl, Long credentialId) {
        if (!StringUtils.hasText(gitUrl)) {
            throw new IllegalArgumentException("Git仓库地址不能为空");
        }
        String rawUrl = gitUrl.trim();
        String authUrl = rawUrl;
        if (credentialId != null) {
            Credential credential = credentialRepository.findById(credentialId)
                    .orElseThrow(() -> new IllegalArgumentException("凭证不存在"));
            authUrl = buildAuthUrl(rawUrl, credential);
        }

        Path tempRoot = null;
        try {
            tempRoot = Files.createTempDirectory("git-branches-");
            String output = runCommandWithOutput(tempRoot, "git", "ls-remote", "--heads", authUrl);
            if (!StringUtils.hasText(output)) {
                return Collections.emptyList();
            }
            return Arrays.stream(output.split("\\R"))
                    .map(String::trim)
                    .filter(line -> !line.isEmpty())
                    .map(line -> {
                        int tabIndex = line.indexOf('\t');
                        String ref = tabIndex >= 0 ? line.substring(tabIndex + 1) : line;
                        if (ref.startsWith("refs/heads/")) {
                            return ref.substring("refs/heads/".length());
                        }
                        return ref;
                    })
                    .map(String::trim)
                    .filter(StringUtils::hasText)
                    .distinct()
                    .sorted(String.CASE_INSENSITIVE_ORDER)
                    .collect(Collectors.toList());
        } catch (IOException e) {
            throw new IllegalStateException("获取Git分支失败: " + e.getMessage(), e);
        } finally {
            if (tempRoot != null) {
                deleteRecursively(tempRoot);
            }
        }
    }

    private void upsertFileInfo(Long projectId,
                                String fileUuid,
                                String packageFilename,
                                Path zipPath,
                                String gitUrl,
                                String branch) throws IOException {
        Optional<FileInfo> existingFileInfo = fileInfoService.getFileInfoByProjectId(projectId);
        FileInfo fileInfo = existingFileInfo.orElseGet(FileInfo::new);

        if (existingFileInfo.isPresent()) {
            String oldPath = existingFileInfo.get().getFilePath();
            if (StringUtils.hasText(oldPath)) {
                try {
                    Files.deleteIfExists(Paths.get(oldPath));
                } catch (Exception ignored) {
                }
            }
        }

        fileInfo.setProjectId(projectId);
        fileInfo.setFileUuid(fileUuid);
        fileInfo.setOriginalFilename(buildDisplayName(gitUrl, branch));
        fileInfo.setFilePath(zipPath.toString());
        fileInfo.setFileType("application/zip");
        fileInfo.setFileSize(Files.size(zipPath));
        fileInfo.setContentSha256(FileContentHashUtil.sha256Hex(zipPath));
        fileInfoService.saveFileInfo(fileInfo);
    }

    private String buildDisplayName(String gitUrl, String branch) {
        String repoName = gitUrl;
        int slash = repoName.lastIndexOf('/');
        if (slash >= 0 && slash < repoName.length() - 1) {
            repoName = repoName.substring(slash + 1);
        }
        if (repoName.endsWith(".git")) {
            repoName = repoName.substring(0, repoName.length() - 4);
        }
        return repoName + "-" + branch + ".zip";
    }

    private void zipDirectory(Path sourceDir, Path targetZip) throws IOException {
        try (ZipOutputStream zipOutputStream = new ZipOutputStream(Files.newOutputStream(targetZip))) {
            Files.walk(sourceDir)
                    .filter(Files::isRegularFile)
                    .forEach(file -> {
                        Path relative = sourceDir.relativize(file);
                        String entryName = relative.toString().replace('\\', '/');
                        if (entryName.equals(".git") || entryName.startsWith(".git/")) {
                            return;
                        }
                        try {
                            zipOutputStream.putNextEntry(new ZipEntry(entryName));
                            Files.copy(file, zipOutputStream);
                            zipOutputStream.closeEntry();
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                    });
        } catch (RuntimeException runtimeException) {
            if (runtimeException.getCause() instanceof IOException) {
                throw (IOException) runtimeException.getCause();
            }
            throw runtimeException;
        }
    }

    private String buildAuthUrl(String rawUrl, Credential credential) {
        String kind = credential.getKind() == null ? "" : credential.getKind().trim().toUpperCase(Locale.ROOT);
        if ("PASSWORD".equals(kind)) {
            if (!StringUtils.hasText(credential.getUsername()) || !StringUtils.hasText(credential.getPassword())) {
                throw new IllegalArgumentException("密码凭证必须包含用户名和密码");
            }
            return buildPasswordAuthUrl(rawUrl, credential.getUsername(), credential.getPassword());
        }
        if ("KEY".equals(kind)) {
            if (!StringUtils.hasText(credential.getAccessKey())) {
                throw new IllegalArgumentException("Key凭证必须包含AccessKey");
            }
            return buildKeyAuthUrl(rawUrl, credential.getAccessKey());
        }
        throw new IllegalArgumentException("不支持的凭证类型: " + kind);
    }

    private String buildPasswordAuthUrl(String rawUrl, String username, String password) {
        if (!(rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))) {
            throw new IllegalArgumentException("仅支持HTTP/HTTPS Git地址");
        }
        String protocol = rawUrl.startsWith("https://") ? "https://" : "http://";
        String rest = rawUrl.substring(protocol.length());
        return protocol
                + urlEncode(username.trim())
                + ":"
                + urlEncode(password.trim())
                + "@"
                + rest;
    }

    private String buildKeyAuthUrl(String rawUrl, String accessKey) {
        if (!(rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))) {
            throw new IllegalArgumentException("仅支持HTTP/HTTPS Git地址");
        }
        String protocol = rawUrl.startsWith("https://") ? "https://" : "http://";
        String rest = rawUrl.substring(protocol.length());
        return protocol + "oauth2:" + urlEncode(accessKey.trim()) + "@" + rest;
    }

    private String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8");
        } catch (Exception e) {
            throw new IllegalArgumentException("凭证编码失败");
        }
    }

    private void runCommand(Path workingDir, String... command) throws IOException {
        executeGitCommand(workingDir, command);
    }

    private String runCommandWithOutput(Path workingDir, String... command) throws IOException {
        return executeGitCommand(workingDir, command);
    }

    private String executeGitCommand(Path workingDir, String... command) throws IOException {
        ProcessBuilder processBuilder = new ProcessBuilder(command);
        processBuilder.directory(workingDir.toFile());
        processBuilder.redirectErrorStream(true);
        Process process = processBuilder.start();

        ByteArrayOutputStream outputBuffer = new ByteArrayOutputStream();
        Thread outputThread = new Thread(() -> {
            try {
                byte[] bytes = new byte[1024];
                int read;
                while ((read = process.getInputStream().read(bytes)) != -1) {
                    outputBuffer.write(bytes, 0, read);
                }
            } catch (IOException ignored) {
            }
        });
        outputThread.setDaemon(true);
        outputThread.start();

        boolean finished;
        try {
            finished = process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                throw new IllegalStateException("Git命令执行超时");
            }
            if (process.exitValue() != 0) {
                String output = new String(outputBuffer.toByteArray(), StandardCharsets.UTF_8);
                throw new IllegalStateException("Git命令执行失败: " + sanitizeOutput(output));
            }
            return new String(outputBuffer.toByteArray(), StandardCharsets.UTF_8);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Git命令执行中断", e);
        }
    }

    private String sanitizeOutput(String output) {
        if (!StringUtils.hasText(output)) {
            return "未知错误";
        }
        String trimmed = output.trim().replaceAll("://[^\\s/@]+:[^\\s/@]+@", "://***:***@");
        return trimmed.length() > 1000 ? trimmed.substring(0, 1000) : trimmed;
    }

    private boolean branchNotFound(String message) {
        if (!StringUtils.hasText(message)) {
            return false;
        }
        String lower = message.toLowerCase(Locale.ROOT);
        return lower.contains("remote branch") && lower.contains("not found");
    }

    private void deleteRecursively(Path path) {
        try {
            if (Files.notExists(path)) {
                return;
            }
            Files.walk(path)
                    .sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }
}
