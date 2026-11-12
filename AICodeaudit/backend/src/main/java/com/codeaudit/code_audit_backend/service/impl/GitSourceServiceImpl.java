package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.GitSourceService;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import com.codeaudit.code_audit_backend.utils.GitAuthenticationSupport;
import com.codeaudit.common.artifact.ArtifactStore;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

@Service
@RequiredArgsConstructor
public class GitSourceServiceImpl implements GitSourceService {

    private static final Logger log = LoggerFactory.getLogger(GitSourceServiceImpl.class);
    private static final long DEFAULT_COMMAND_TIMEOUT_SECONDS = 300;
    private static final String HTTP_VERSION_11 = "HTTP/1.1";
    private static final String CACHE_DIRECTORY_NAME = ".git-source-cache";
    private static final String CACHE_REPOSITORY_NAME = "repo";
    private static final String CACHE_METADATA_NAME = "source.properties";
    private static final String CACHE_WORK_BRANCH = "source-cache";

    private final CredentialRepository credentialRepository;
    private final FileInfoService fileInfoService;
    private final ArtifactStore artifactStore;
    private final MultiEcosystemDependencyFetcher dependencyFetcher;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    @Value("${git-source.package.max-source-size-mb:2048}")
    private long maxSourceSizeMb;

    @Value("${git-source.package.max-zip-size-mb:1024}")
    private long maxZipSizeMb;

    @Value("${git-source.command.timeout-seconds:" + DEFAULT_COMMAND_TIMEOUT_SECONDS + "}")
    private long commandTimeoutSeconds;

    private final ConcurrentMap<Long, Object> projectLocks = new ConcurrentHashMap<Long, Object>();

    @Override
    public GitSourceService.GitFetchOutcome fetchAndPackage(Long projectId, String gitUrl, String gitBranch, Long credentialId,
            boolean fetchDependencies, boolean forceRefresh) {
        if (projectId == null) {
            throw new IllegalArgumentException("项目ID不能为空");
        }
        if (!StringUtils.hasText(gitUrl)) {
            throw new IllegalArgumentException("Git仓库地址不能为空");
        }
        String branch = StringUtils.hasText(gitBranch) ? gitBranch.trim() : "main";
        String rawUrl = gitUrl.trim();
        Credential credential = null;
        if (credentialId != null) {
            credential = credentialRepository.findById(credentialId)
                    .orElseThrow(() -> new IllegalArgumentException("凭证不存在"));
        }

        Object projectLock = projectLocks.computeIfAbsent(projectId, ignored -> new Object());
        synchronized (projectLock) {
            Path tempRoot = null;
            try {
                tempRoot = Files.createTempDirectory("git-source-auth-");
                try (GitAuthenticationSupport.Context auth = GitAuthenticationSupport.build(rawUrl, credential, tempRoot)) {
                    Path uploadDir = Paths.get(uploadFilePath);
                    Files.createDirectories(uploadDir);
                    Path projectCacheDir = uploadDir.resolve(CACHE_DIRECTORY_NAME).resolve(String.valueOf(projectId));
                    Path sourceDir = projectCacheDir.resolve(CACHE_REPOSITORY_NAME);
                    Path metadataPath = projectCacheDir.resolve(CACHE_METADATA_NAME);
                    Files.createDirectories(projectCacheDir);

                    String sourceKey = buildSourceKey(rawUrl, branch, fetchDependencies);
                    CacheMetadata previousMetadata = readCacheMetadata(metadataPath);
                    String fetchedCommit = fetchBranchIncrementally(projectCacheDir, sourceDir, auth, branch);
                    Optional<FileInfo> existingFileInfo = fileInfoService.getFileInfoByProjectId(projectId);

                    if (!forceRefresh && previousMetadata.matches(sourceKey, fetchedCommit)) {
                        Optional<String> reusablePackage = reusablePackageFilename(existingFileInfo, rawUrl, branch);
                        if (reusablePackage.isPresent()) {
                            log.info("Git source unchanged, reusing package projectId={} branch={} commit={}",
                                    projectId, branch, shortCommit(fetchedCommit));
                            clearCachedWorkTree(sourceDir);
                            return new GitSourceService.GitFetchOutcome(reusablePackage.get(), null);
                        }
                    }

                    GitSourceService.GitFetchOutcome outcome = packageSourceTree(projectId, uploadDir, sourceDir,
                            rawUrl, branch, fetchDependencies, fetchedCommit, existingFileInfo);
                    log.info("Git source cache updated projectId={} branch={} commit={} depFailures={}",
                            projectId, branch, shortCommit(fetchedCommit), outcome.getDependencyFetchFailures().size());
                    return outcome;
                }
            } catch (IllegalStateException e) {
                throw new IllegalStateException(buildGitFetchFailureMessage(e.getMessage()), e);
            } catch (IOException e) {
                throw new IllegalStateException("Git拉取并打包失败: " + e.getMessage(), e);
            } finally {
                if (tempRoot != null) {
                    deleteRecursively(tempRoot);
                }
            }
        }
    }

    @Override
    public GitSourceService.GitFetchOutcome repackageFromLocalCache(Long projectId, String gitUrl,
            String gitBranch, boolean fetchDependencies) {
        if (projectId == null) {
            throw new IllegalArgumentException("项目ID不能为空");
        }
        if (!StringUtils.hasText(gitUrl)) {
            throw new IllegalArgumentException("Git仓库地址不能为空");
        }
        String branch = StringUtils.hasText(gitBranch) ? gitBranch.trim() : "main";
        String rawUrl = gitUrl.trim();

        Object projectLock = projectLocks.computeIfAbsent(projectId, ignored -> new Object());
        synchronized (projectLock) {
            Path uploadDir = Paths.get(uploadFilePath);
            Path projectCacheDir = uploadDir.resolve(CACHE_DIRECTORY_NAME).resolve(String.valueOf(projectId));
            Path sourceDir = projectCacheDir.resolve(CACHE_REPOSITORY_NAME);
            Path metadataPath = projectCacheDir.resolve(CACHE_METADATA_NAME);
            // 缓存定位失败在 IO 包装之外抛出，保证调用方拿到 LocalCacheUnavailableException 而非重打包失败
            String commit = resolveCachedCommit(sourceDir, metadataPath);
            try {
                Files.createDirectories(uploadDir);
                Optional<FileInfo> existingFileInfo = fileInfoService.getFileInfoByProjectId(projectId);
                GitSourceService.GitFetchOutcome outcome = packageSourceTree(projectId, uploadDir, sourceDir,
                        rawUrl, branch, fetchDependencies, commit, existingFileInfo);
                log.info("Git source repackaged from local cache projectId={} branch={} commit={} depFailures={}",
                        projectId, branch, shortCommit(commit), outcome.getDependencyFetchFailures().size());
                return outcome;
            } catch (IOException e) {
                throw new IllegalStateException("Git本地缓存重打包失败: " + e.getMessage(), e);
            }
        }
    }

    /** 本地缓存已拉取的 commit：元数据缺失、仓库缺失或不含该 commit 均视为缓存不可用（调用方回退远程）。 */
    private String resolveCachedCommit(Path sourceDir, Path metadataPath) {
        CacheMetadata metadata = readCacheMetadata(metadataPath);
        if (!StringUtils.hasText(metadata.commit) || !Files.isDirectory(sourceDir.resolve(".git"))) {
            throw new GitSourceService.LocalCacheUnavailableException("本地源码缓存元数据缺失");
        }
        try {
            runGit(sourceDir, Collections.<String, String>emptyMap(), false,
                    "cat-file", "-e", metadata.commit + "^{commit}");
            return metadata.commit;
        } catch (IOException ex) {
            throw new GitSourceService.LocalCacheUnavailableException("本地源码缓存不可读: " + ex.getMessage());
        } catch (IllegalStateException ex) {
            throw new GitSourceService.LocalCacheUnavailableException("本地源码缓存缺少已拉取的 commit");
        }
    }

    /**
     * 已定位 commit 的源码树打包：checkout →（可选）拉依赖 → zip → 同步 FileInfo → 写缓存元数据。
     * fetchAndPackage（远程路径）与 repackageFromLocalCache（本地缓存路径）共用。
     */
    private GitSourceService.GitFetchOutcome packageSourceTree(Long projectId, Path uploadDir, Path sourceDir,
            String rawUrl, String branch, boolean fetchDependencies, String commit,
            Optional<FileInfo> existingFileInfo) throws IOException {
        List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> depFetchFailures =
                new ArrayList<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>();
        checkoutCommit(sourceDir, commit);
        if (fetchDependencies) {
            // 尽力拉取：失败转明细（不阻断打包与保存），进入项目时气泡提示
            depFetchFailures = dependencyFetcher.fetchDependencies(sourceDir, dependencyCacheRoot(uploadDir));
        }
        String uuid = UUID.randomUUID().toString();
        String packageFilename = uuid + ".zip";
        Path zipPath = uploadDir.resolve(packageFilename);
        validateSourceSize(sourceDir);
        zipDirectory(sourceDir, zipPath, packageFilename);
        validateZipSize(zipPath, packageFilename);

        upsertFileInfo(projectId, uuid, packageFilename, zipPath, rawUrl, branch, existingFileInfo);
        // 元数据仅是缓存复用键；此处失败若上抛，FileInfo 已换新而调用方可能保留旧 uuid（保存软路径），
        // 二者将指向不一致——降级为告警，代价只是下次拉取无法复用、重新打包
        writeCacheMetadataQuietly(uploadDir.resolve(CACHE_DIRECTORY_NAME).resolve(String.valueOf(projectId))
                .resolve(CACHE_METADATA_NAME),
                buildSourceKey(rawUrl, branch, fetchDependencies), commit);
        clearCachedWorkTree(sourceDir);
        return new GitSourceService.GitFetchOutcome(packageFilename, depFetchFailures);
    }

    @Override
    public List<String> listRemoteBranches(String gitUrl, Long credentialId) {
        if (!StringUtils.hasText(gitUrl)) {
            throw new IllegalArgumentException("Git仓库地址不能为空");
        }
        String rawUrl = gitUrl.trim();
        Credential credential = null;
        if (credentialId != null) {
            credential = credentialRepository.findById(credentialId)
                    .orElseThrow(() -> new IllegalArgumentException("凭证不存在"));
        }

        Path tempRoot = null;
        try {
            tempRoot = Files.createTempDirectory("git-branches-");
            String output;
            try (GitAuthenticationSupport.Context auth = GitAuthenticationSupport.build(rawUrl, credential, tempRoot)) {
                output = listRemoteBranchesWithFallbacks(tempRoot, auth);
            }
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
                                String branch,
                                Optional<FileInfo> existingFileInfo) throws IOException {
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

    private String fetchBranchIncrementally(Path projectCacheDir,
                                            Path sourceDir,
                                            GitAuthenticationSupport.Context auth,
                                            String branch) throws IOException {
        String normalizedBranch = normalizeBranch(branch);
        if (!StringUtils.hasText(normalizedBranch)) {
            normalizedBranch = "main";
        }
        validateBranchName(projectCacheDir, normalizedBranch);
        ensureCacheRepository(projectCacheDir, sourceDir);

        String remoteRef = "refs/heads/" + normalizedBranch;
        List<FetchPlan> plans = Arrays.asList(
                new FetchPlan(true, false),
                new FetchPlan(true, true),
                new FetchPlan(false, true)
        );
        IllegalStateException lastError = null;
        for (FetchPlan plan : plans) {
            try {
                List<String> args = new java.util.ArrayList<String>();
                args.add("fetch");
                if (plan.shallow) {
                    args.add("--depth");
                    args.add("1");
                }
                args.add("--force");
                args.add("--no-tags");
                args.add(auth.getRepositoryUrl());
                args.add(remoteRef);
                runGit(sourceDir, auth.getEnvironment(), plan.resilientHttp, args.toArray(new String[0]));
                return runGitWithOutput(sourceDir, Collections.<String, String>emptyMap(), false,
                        "rev-parse", "FETCH_HEAD").trim();
            } catch (IllegalStateException ex) {
                lastError = ex;
                if (branchNotFound(ex.getMessage()) || !shouldTryNextGitPlan(ex.getMessage())) {
                    break;
                }
            }
        }
        throw lastError != null ? lastError : new IllegalStateException("Git增量拉取失败");
    }

    private void validateBranchName(Path workingDir, String branch) throws IOException {
        runGit(workingDir, Collections.<String, String>emptyMap(), false,
                "check-ref-format", "--branch", branch);
    }

    private void ensureCacheRepository(Path projectCacheDir, Path sourceDir) throws IOException {
        if (Files.isDirectory(sourceDir.resolve(".git"))) {
            try {
                String insideWorkTree = runGitWithOutput(sourceDir, Collections.<String, String>emptyMap(), false,
                        "rev-parse", "--is-inside-work-tree").trim();
                if ("true".equalsIgnoreCase(insideWorkTree)) {
                    return;
                }
            } catch (IllegalStateException ex) {
                log.warn("Git source cache is invalid and will be rebuilt: {}", sourceDir);
            }
        }

        deleteRecursively(sourceDir);
        Files.createDirectories(projectCacheDir);
        runGit(projectCacheDir, Collections.<String, String>emptyMap(), false,
                "init", "--quiet", sourceDir.toString());
    }

    private void checkoutCommit(Path sourceDir, String commit) throws IOException {
        runGit(sourceDir, Collections.<String, String>emptyMap(), false,
                "checkout", "--force", "-B", CACHE_WORK_BRANCH, commit);
        runGit(sourceDir, Collections.<String, String>emptyMap(), false,
                "reset", "--hard", commit);
        runGit(sourceDir, Collections.<String, String>emptyMap(), false,
                "clean", "-ffdx");
    }

    private void clearCachedWorkTree(Path sourceDir) {
        if (!Files.isDirectory(sourceDir)) {
            return;
        }
        try (Stream<Path> children = Files.list(sourceDir)) {
            children
                    .filter(path -> !".git".equals(path.getFileName().toString()))
                    .forEach(this::deleteRecursively);
        } catch (IOException ex) {
            log.warn("Failed to trim Git source cache work tree: {}", sourceDir);
        }
    }

    private Optional<String> reusablePackageFilename(Optional<FileInfo> existingFileInfo,
                                                     String gitUrl,
                                                     String branch) {
        if (!existingFileInfo.isPresent()) {
            return Optional.empty();
        }
        FileInfo fileInfo = existingFileInfo.get();
        if (!buildDisplayName(gitUrl, branch).equals(fileInfo.getOriginalFilename())
                || !StringUtils.hasText(fileInfo.getFilePath())) {
            return Optional.empty();
        }
        try {
            Path packagePath = Paths.get(fileInfo.getFilePath());
            if (!Files.isRegularFile(packagePath)) {
                return Optional.empty();
            }
            if (fileInfo.getFileSize() != null && fileInfo.getFileSize().longValue() != Files.size(packagePath)) {
                return Optional.empty();
            }
            return Optional.of(packagePath.getFileName().toString());
        } catch (Exception ex) {
            return Optional.empty();
        }
    }

    /** 开关参与 sourceKey：依赖拉取开关翻转后缓存元数据失配，强制重新打包。 */
    private String buildSourceKey(String gitUrl, String branch, boolean fetchDependencies) {
        MessageDigest digest = FileContentHashUtil.newDigest();
        digest.update(gitUrl.trim().getBytes(StandardCharsets.UTF_8));
        digest.update((byte) '\n');
        digest.update(normalizeBranch(branch).getBytes(StandardCharsets.UTF_8));
        digest.update((byte) '\n');
        digest.update(("fetchDeps=" + fetchDependencies).getBytes(StandardCharsets.UTF_8));
        return FileContentHashUtil.toHex(digest.digest());
    }

    /** 依赖拉取共享缓存根：各生态子目录（m2-repo/npm/go/composer），随 uploads 卷持久化。 */
    private Path dependencyCacheRoot(Path uploadDir) {
        return uploadDir.resolve(".dep-cache");
    }

    private CacheMetadata readCacheMetadata(Path metadataPath) {
        if (!Files.isRegularFile(metadataPath)) {
            return CacheMetadata.empty();
        }
        Properties properties = new Properties();
        try (InputStream input = Files.newInputStream(metadataPath)) {
            properties.load(input);
            return new CacheMetadata(properties.getProperty("sourceKey"), properties.getProperty("commit"));
        } catch (Exception ex) {
            log.warn("Failed to read Git source cache metadata: {}", metadataPath);
            return CacheMetadata.empty();
        }
    }

    private void writeCacheMetadata(Path metadataPath, String sourceKey, String commit) throws IOException {
        Properties properties = new Properties();
        properties.setProperty("sourceKey", sourceKey);
        properties.setProperty("commit", commit);
        try (OutputStream output = Files.newOutputStream(metadataPath)) {
            properties.store(output, "Git source cache metadata");
        }
    }

    private void writeCacheMetadataQuietly(Path metadataPath, String sourceKey, String commit) {
        try {
            writeCacheMetadata(metadataPath, sourceKey, commit);
        } catch (IOException ex) {
            log.warn("Failed to persist Git source cache metadata (next fetch will repackage): {} ({})",
                    metadataPath, ex.getMessage());
        }
    }

    private String shortCommit(String commit) {
        if (!StringUtils.hasText(commit)) {
            return "unknown";
        }
        String trimmed = commit.trim();
        return trimmed.length() > 12 ? trimmed.substring(0, 12) : trimmed;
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

    private void zipDirectory(Path sourceDir, Path targetZip, String targetKey) throws IOException {
        // 写经 ArtifactStore（local=本地；s3=写穿对象存储+本地缓存），close 即完成上传
        try (ZipOutputStream zipOutputStream = new ZipOutputStream(artifactStore.openOutputStream(targetKey))) {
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

    private void validateSourceSize(Path sourceDir) throws IOException {
        long limitBytes = toBytes(maxSourceSizeMb);
        long sourceBytes = calculateSourceSize(sourceDir);
        if (sourceBytes > limitBytes) {
            throw new IllegalArgumentException("Git源码目录过大，当前 "
                    + toMb(sourceBytes) + "MB，限制 " + maxSourceSizeMb + "MB");
        }
    }

    private void validateZipSize(Path zipPath, String key) throws IOException {
        long limitBytes = toBytes(maxZipSizeMb);
        long zipBytes = Files.size(zipPath);
        if (zipBytes > limitBytes) {
            try {
                artifactStore.delete(key);
            } catch (IOException ignored) {
            }
            throw new IllegalArgumentException("Git打包制品过大，当前 "
                    + toMb(zipBytes) + "MB，限制 " + maxZipSizeMb + "MB");
        }
    }

    private long calculateSourceSize(Path sourceDir) throws IOException {
        try (Stream<Path> stream = Files.walk(sourceDir)) {
            return stream
                    .filter(Files::isRegularFile)
                    .filter(path -> !isGitInternalPath(sourceDir, path))
                    .mapToLong(path -> {
                        try {
                            return Files.size(path);
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                    })
                    .sum();
        } catch (RuntimeException e) {
            if (e.getCause() instanceof IOException) {
                throw (IOException) e.getCause();
            }
            throw e;
        }
    }

    private boolean isGitInternalPath(Path sourceDir, Path path) {
        String entryName = sourceDir.relativize(path).toString().replace('\\', '/');
        return entryName.equals(".git") || entryName.startsWith(".git/");
    }

    private long toBytes(long mb) {
        long normalized = Math.max(1L, mb);
        return normalized * 1024L * 1024L;
    }

    private long toMb(long bytes) {
        return (long) Math.ceil((double) bytes / 1024D / 1024D);
    }

    private String executeGitCommand(Path workingDir, Map<String, String> environment, String... command)
            throws IOException {
        ProcessBuilder processBuilder = new ProcessBuilder(command);
        processBuilder.directory(workingDir.toFile());
        processBuilder.environment().put("GIT_TERMINAL_PROMPT", "0");
        processBuilder.environment().put("GIT_LFS_SKIP_SMUDGE", "1");
        processBuilder.environment().put("GIT_ASKPASS", "echo");
        processBuilder.environment().put("SSH_ASKPASS", "echo");
        if (environment != null && !environment.isEmpty()) {
            processBuilder.environment().putAll(environment);
        }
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
            finished = process.waitFor(normalizedCommandTimeoutSeconds(), TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                throw new IllegalStateException("Git命令执行超时（" + normalizedCommandTimeoutSeconds() + "s）");
            }
            outputThread.join();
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

    private String listRemoteBranchesWithFallbacks(Path tempRoot, GitAuthenticationSupport.Context auth) throws IOException {
        try {
            return runGitWithOutput(tempRoot, auth.getEnvironment(), false,
                    "ls-remote", "--heads", auth.getRepositoryUrl());
        } catch (IllegalStateException ex) {
            if (!shouldTryNextGitPlan(ex.getMessage())) {
                throw ex;
            }
            return runGitWithOutput(tempRoot, auth.getEnvironment(), true,
                    "ls-remote", "--heads", auth.getRepositoryUrl());
        }
    }

    private String sanitizeOutput(String output) {
        if (!StringUtils.hasText(output)) {
            return "未知错误";
        }
        String trimmed = output.trim()
                .replaceAll("://[^\\s/@]+:[^\\s/@]+@", "://***:***@")
                .replaceAll("(?m)^Cloning into '[^']+'\\.\\.\\.\\s*", "")
                .replaceAll("(?m)^Cloning into \"[^\"]+\"\\.\\.\\.\\s*", "")
                .replaceAll("/[^\\s'\"]*git-source-[^\\s'\"]*", "<temp-git-dir>")
                .replaceAll("/[^\\s'\"]*git-branches-[^\\s'\"]*", "<temp-git-dir>");
        return trimmed.length() > 1000 ? trimmed.substring(0, 1000) : trimmed;
    }

    private String buildGitFetchFailureMessage(String rawMessage) {
        String detail = sanitizeOutput(rawMessage);
        String lower = detail.toLowerCase(Locale.ROOT);
        String hint;
        if (lower.contains("http code = 422") || lower.contains("http 422")) {
            hint = "远端 Git 服务拒绝了本次拉取请求（HTTP 422），常见原因是仓库地址/分支不匹配、凭证权限不足、仓库过大或服务端代理限制。";
        } else if (lower.contains("authentication failed") || lower.contains("could not read username")
                || lower.contains("access denied") || lower.contains("not authorized")) {
            hint = "Git 认证失败，请检查凭证是否正确且具备读取仓库权限。";
        } else if (branchNotFound(detail)) {
            hint = "Git 分支不存在，请重新选择远端分支。";
        } else if (lower.contains("remote end hung up") || lower.contains("rpc failed")) {
            hint = "远端 Git 服务中断了拉取连接，可能与仓库大小、网络代理或服务端限制有关。";
        } else if (lower.contains("repository not found") || lower.contains("not found")) {
            hint = "Git 仓库不存在或当前凭证无权访问。";
        } else {
            hint = "无法拉取 Git 仓库，请检查仓库地址、分支、凭证和网络连通性。";
        }
        return "Git拉取并打包失败: " + hint + " 远端信息: " + detail;
    }

    private boolean shouldTryNextGitPlan(String message) {
        if (!StringUtils.hasText(message)) {
            return false;
        }
        String lower = message.toLowerCase(Locale.ROOT);
        return lower.contains("rpc failed")
                || lower.contains("remote end hung up")
                || lower.contains("early eof")
                || lower.contains("the remote end hung up unexpectedly")
                || lower.contains("connection reset")
                || lower.contains("connection timed out")
                || lower.contains("operation timed out")
                || lower.contains("failed to connect")
                || lower.contains("could not resolve host")
                || lower.contains("gnutls recv error")
                || lower.contains("curl 18")
                || lower.contains("curl 28")
                || lower.contains("curl 56")
                || lower.contains("http code = 408")
                || lower.contains("http code = 429")
                || lower.contains("http code = 422")
                || lower.contains("http code = 500")
                || lower.contains("http code = 502")
                || lower.contains("http code = 503")
                || lower.contains("http code = 504")
                || lower.contains("http 408")
                || lower.contains("http 429")
                || lower.contains("http 422")
                || lower.contains("http 500")
                || lower.contains("http 502")
                || lower.contains("http 503")
                || lower.contains("http 504")
                || lower.contains("server aborted")
                || lower.contains("invalid index-pack output")
                || lower.contains("index-pack failed")
                || lower.contains("expected flush")
                || lower.contains("does not support shallow")
                || lower.contains("shallow update not allowed")
                || lower.contains("tls")
                || lower.contains("ssl")
                || lower.contains("timeout")
                || lower.contains("http/2")
                || lower.contains("stream");
    }

    private boolean branchNotFound(String message) {
        if (!StringUtils.hasText(message)) {
            return false;
        }
        String lower = message.toLowerCase(Locale.ROOT);
        return (lower.contains("remote branch") && lower.contains("not found"))
                || lower.contains("couldn't find remote ref")
                || lower.contains("remote ref does not exist");
    }

    private void runGit(Path workingDir, Map<String, String> environment, boolean resilientHttp, String... args)
            throws IOException {
        List<String> command = new java.util.ArrayList<>();
        command.add("git");
        if (resilientHttp) {
            addResilientHttpOptions(command);
        }
        command.addAll(Arrays.asList(args));
        executeGitCommand(workingDir, environment, command.toArray(new String[0]));
    }

    private String runGitWithOutput(Path workingDir, Map<String, String> environment, boolean resilientHttp, String... args)
            throws IOException {
        List<String> command = new java.util.ArrayList<>();
        command.add("git");
        if (resilientHttp) {
            addResilientHttpOptions(command);
        }
        command.addAll(Arrays.asList(args));
        return executeGitCommand(workingDir, environment, command.toArray(new String[0]));
    }

    private void addResilientHttpOptions(List<String> command) {
        command.add("-c");
        command.add("http.version=" + HTTP_VERSION_11);
        command.add("-c");
        command.add("http.lowSpeedLimit=0");
        command.add("-c");
        command.add("http.lowSpeedTime=999");
        command.add("-c");
        command.add("http.postBuffer=524288000");
        command.add("-c");
        command.add("core.compression=0");
    }

    private String normalizeBranch(String branch) {
        if (!StringUtils.hasText(branch)) {
            return "";
        }
        String normalized = branch.trim();
        if (normalized.startsWith("refs/heads/")) {
            normalized = normalized.substring("refs/heads/".length());
        }
        if (normalized.startsWith("origin/")) {
            normalized = normalized.substring("origin/".length());
        }
        return normalized;
    }

    private long normalizedCommandTimeoutSeconds() {
        return Math.max(60L, commandTimeoutSeconds);
    }

    private static final class FetchPlan {
        private final boolean shallow;
        private final boolean resilientHttp;

        private FetchPlan(boolean shallow, boolean resilientHttp) {
            this.shallow = shallow;
            this.resilientHttp = resilientHttp;
        }
    }

    private static final class CacheMetadata {
        private final String sourceKey;
        private final String commit;

        private CacheMetadata(String sourceKey, String commit) {
            this.sourceKey = sourceKey;
            this.commit = commit;
        }

        private static CacheMetadata empty() {
            return new CacheMetadata(null, null);
        }

        private boolean matches(String expectedSourceKey, String expectedCommit) {
            return StringUtils.hasText(sourceKey)
                    && StringUtils.hasText(commit)
                    && sourceKey.equals(expectedSourceKey)
                    && commit.equals(expectedCommit);
        }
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
