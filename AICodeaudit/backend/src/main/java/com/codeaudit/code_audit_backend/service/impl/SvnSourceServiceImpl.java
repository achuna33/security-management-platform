package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO;
import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.SvnSourceService;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import com.codeaudit.common.artifact.ArtifactStore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.tmatesoft.svn.core.SVNDepth;
import org.tmatesoft.svn.core.io.SVNRepository;
import org.tmatesoft.svn.core.io.SVNRepositoryFactory;
import org.tmatesoft.svn.core.SVNDirEntry;
import org.tmatesoft.svn.core.SVNException;
import org.tmatesoft.svn.core.SVNNodeKind;
import org.tmatesoft.svn.core.SVNURL;
import org.tmatesoft.svn.core.auth.BasicAuthenticationManager;
import org.tmatesoft.svn.core.internal.io.dav.DAVRepositoryFactory;
import org.tmatesoft.svn.core.internal.io.fs.FSRepositoryFactory;
import org.tmatesoft.svn.core.internal.io.svn.SVNRepositoryFactoryImpl;
import org.tmatesoft.svn.core.wc.SVNRevision;
import org.tmatesoft.svn.core.wc2.SvnCheckout;
import org.tmatesoft.svn.core.wc2.SvnOperationFactory;
import org.tmatesoft.svn.core.wc2.SvnTarget;
import org.tmatesoft.svn.core.wc2.SvnUpdate;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * SVN 源码拉取实现：SVNKit 纯 Java（http(s):// 与 svn:// 协议；svn+ssh 暂不支持）。
 * 与 GitSourceServiceImpl 同构——projectId 级锁、缓存复用短路（sourceKey+revision）、
 * 依赖尽力拉取、换 uuid 打包（剔除 .svn）、FileInfo 原行 upsert。
 * 与 Git 不同点：本地缓存保留完整工作副本（SVN 无 .git 式裸库，保留副本换取
 * "仅依赖口径翻转"时的离线重打包能力）。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class SvnSourceServiceImpl implements SvnSourceService {

    private static final String CACHE_DIRECTORY_NAME = ".svn-source-cache";
    private static final String CACHE_WORK_NAME = "work";
    private static final String CACHE_METADATA_NAME = "source.properties";
    private static final long MB = 1024L * 1024L;

    static {
        // SVNKit 协议工厂注册（http(s)/svn/file 本地仓库，供测试 file:// fixture 复用）
        DAVRepositoryFactory.setup();
        SVNRepositoryFactoryImpl.setup();
        FSRepositoryFactory.setup();
    }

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

    private final ConcurrentMap<Long, Object> projectLocks = new ConcurrentHashMap<Long, Object>();

    @Override
    public SvnFetchOutcome fetchAndPackage(Long projectId, String svnUrl, String svnPath, Long credentialId,
            boolean fetchDependencies, boolean forceRefresh) {
        if (projectId == null) {
            throw new IllegalArgumentException("项目ID不能为空");
        }
        SVNURL rootUrl = parseRootUrl(svnUrl);
        String path = normalizeVersionPath(svnPath);
        Credential credential = loadCredential(credentialId);

        Object projectLock = projectLocks.computeIfAbsent(projectId, ignored -> new Object());
        synchronized (projectLock) {
            try {
                Path uploadDir = Paths.get(uploadFilePath);
                Files.createDirectories(uploadDir);
                Path projectCacheDir = uploadDir.resolve(CACHE_DIRECTORY_NAME).resolve(String.valueOf(projectId));
                Path workDir = projectCacheDir.resolve(CACHE_WORK_NAME);
                Path metadataPath = projectCacheDir.resolve(CACHE_METADATA_NAME);
                Files.createDirectories(projectCacheDir);

                String sourceKey = buildSourceKey(rootUrl, path, fetchDependencies);
                CacheMetadata previousMetadata = readCacheMetadata(metadataPath);
                // 工作副本与远程 URL 绑定：sourceKey 变化必须清副本，否则 doUpdate 会从旧 URL 更新
                if (!sourceKey.equals(previousMetadata.sourceKey)) {
                    deleteRecursively(workDir);
                }

                long revision = checkoutOrUpdate(workDir, rootUrl, path, credential,
                        previousMetadata.matchesSourceKey(sourceKey));

                if (!forceRefresh && previousMetadata.matches(sourceKey, String.valueOf(revision))) {
                    Optional<FileInfo> existingFileInfo = fileInfoService.getFileInfoByProjectId(projectId);
                    Optional<String> reusable = reusablePackageFilename(existingFileInfo, rootUrl, path);
                    if (reusable.isPresent()) {
                        log.info("SVN source unchanged, reusing package projectId={} path={} revision={}",
                                projectId, path, revision);
                        return new SvnFetchOutcome(reusable.get(), null);
                    }
                }

                SvnFetchOutcome outcome = packageWorkTree(projectId, uploadDir, workDir,
                        rootUrl, path, fetchDependencies, String.valueOf(revision));
                log.info("SVN source cache updated projectId={} path={} revision={} depFailures={}",
                        projectId, path, revision, outcome.getDependencyFetchFailures().size());
                return outcome;
            } catch (SVNException e) {
                throw new IllegalStateException("SVN拉取失败: "
                        + (e.getErrorMessage() != null ? e.getErrorMessage().getMessage() : e.getMessage()), e);
            } catch (IOException e) {
                throw new IllegalStateException("SVN拉取并打包失败: " + e.getMessage(), e);
            }
        }
    }

    @Override
    public SvnFetchOutcome repackageFromLocalCache(Long projectId, String svnUrl, String svnPath,
            boolean fetchDependencies) {
        if (projectId == null) {
            throw new IllegalArgumentException("项目ID不能为空");
        }
        SVNURL rootUrl = parseRootUrl(svnUrl);
        String path = normalizeVersionPath(svnPath);

        Object projectLock = projectLocks.computeIfAbsent(projectId, ignored -> new Object());
        synchronized (projectLock) {
            Path uploadDir = Paths.get(uploadFilePath);
            Path projectCacheDir = uploadDir.resolve(CACHE_DIRECTORY_NAME).resolve(String.valueOf(projectId));
            Path workDir = projectCacheDir.resolve(CACHE_WORK_NAME);
            Path metadataPath = projectCacheDir.resolve(CACHE_METADATA_NAME);
            // 缓存定位失败在 IO 包装之外抛出，保证调用方拿到 LocalCacheUnavailableException
            String revision = resolveCachedRevision(workDir, metadataPath);
            try {
                Files.createDirectories(uploadDir);
                Optional<FileInfo> existingFileInfo = fileInfoService.getFileInfoByProjectId(projectId);
                SvnFetchOutcome outcome = packageWorkTree(projectId, uploadDir, workDir,
                        rootUrl, path, fetchDependencies, revision);
                log.info("SVN source repackaged from local cache projectId={} path={} revision={}",
                        projectId, path, revision);
                return outcome;
            } catch (IOException e) {
                throw new IllegalStateException("SVN本地缓存重打包失败: " + e.getMessage(), e);
            }
        }
    }

    @Override
    public List<String> listVersionPaths(String svnUrl, Long credentialId) {
        SVNURL rootUrl = parseRootUrl(svnUrl);
        Credential credential = loadCredential(credentialId);
        try {
            SVNRepository repository = SVNRepositoryFactory.create(rootUrl);
            applyAuthentication(repository, credential);
            List<String> paths = new ArrayList<>();
            for (SVNDirEntry entry : listDirectory(repository, "")) {
                if (entry.getKind() != SVNNodeKind.DIR || !StringUtils.hasText(entry.getName())) {
                    continue;
                }
                String name = entry.getName();
                if ("trunk".equals(name)) {
                    paths.add("trunk");
                    continue;
                }
                if ("branches".equals(name) || "tags".equals(name)) {
                    for (SVNDirEntry child : listDirectory(repository, name)) {
                        if (child.getKind() == SVNNodeKind.DIR && StringUtils.hasText(child.getName())) {
                            paths.add(name + "/" + child.getName());
                        }
                    }
                }
            }
            return paths.stream().distinct()
                    .sorted(String.CASE_INSENSITIVE_ORDER)
                    .collect(Collectors.toList());
        } catch (SVNException e) {
            throw new IllegalStateException("获取SVN版本路径失败: "
                    + (e.getErrorMessage() != null ? e.getErrorMessage().getMessage() : e.getMessage()), e);
        }
    }

    // ── 内部实现 ────────────────────────────────────────────────────────────

    private static SVNURL parseRootUrl(String svnUrl) {
        if (!StringUtils.hasText(svnUrl)) {
            throw new IllegalArgumentException("SVN仓库地址不能为空");
        }
        String trimmed = svnUrl.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        boolean fileUrlAllowed = Boolean.getBoolean("svn-source.allow-file-url");
        if (!lower.startsWith("http://") && !lower.startsWith("https://") && !lower.startsWith("svn://")
                && !(fileUrlAllowed && lower.startsWith("file://"))) {
            throw new IllegalArgumentException("SVN地址仅支持 http(s):// 或 svn:// 协议（svn+ssh 暂不支持）");
        }
        try {
            return SVNURL.parseURIEncoded(trimmed);
        } catch (SVNException e) {
            throw new IllegalArgumentException("SVN地址无效: " + e.getMessage());
        }
    }

    private static String normalizeVersionPath(String svnPath) {
        String trimmed = StringUtils.hasText(svnPath) ? svnPath.trim() : "";
        while (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1);
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.split("/").length > 2) {
            throw new IllegalArgumentException("SVN版本路径只支持一至两级（如 trunk、branches/1.0）");
        }
        return trimmed.isEmpty() ? "trunk" : trimmed;
    }

    private Credential loadCredential(Long credentialId) {
        if (credentialId == null) {
            return null;
        }
        Credential credential = credentialRepository.findById(credentialId)
                .orElseThrow(() -> new IllegalArgumentException("凭证不存在"));
        String kind = credential.getKind() == null ? "" : credential.getKind().trim().toUpperCase(Locale.ROOT);
        if (!"PASSWORD".equals(kind)) {
            throw new IllegalArgumentException("SVN拉取暂只支持用户名密码凭证（PASSWORD），SSH密钥凭证请用于Git");
        }
        if (!StringUtils.hasText(credential.getUsername()) || !StringUtils.hasText(credential.getPassword())) {
            throw new IllegalArgumentException("密码凭证必须包含用户名和密码");
        }
        return credential;
    }

    private static void applyAuthentication(SVNRepository repository, Credential credential) {
        if (credential != null) {
            repository.setAuthenticationManager(BasicAuthenticationManager.newInstance(
                    credential.getUsername(), credential.getPassword().toCharArray()));
        }
    }

    @SuppressWarnings("unchecked")
    private static List<SVNDirEntry> listDirectory(SVNRepository repository, String path)
            throws SVNException {
        Collection entries = repository.getDir(path, SVNRevision.HEAD.getNumber(), null,
                (Collection<SVNDirEntry>) null);
        return entries == null ? Collections.<SVNDirEntry>emptyList()
                : new ArrayList<>((Collection<SVNDirEntry>) entries);
    }

    /** 工作副本检出/更新：sourceKey 未变且副本存在走 doUpdate（增量），否则清空后全量检出。 */
    private long checkoutOrUpdate(Path workDir, SVNURL rootUrl, String path,
                                  Credential credential, boolean incrementalAllowed)
            throws SVNException, IOException {
        boolean hasWorkingCopy = Files.isDirectory(workDir.resolve(".svn"));
        SvnOperationFactory factory = buildOperationFactory(credential);
        try {
            if (incrementalAllowed && hasWorkingCopy) {
                SvnUpdate update = factory.createUpdate();
                update.setSingleTarget(SvnTarget.fromFile(workDir.toFile()));
                update.setRevision(SVNRevision.HEAD);
                update.setDepth(SVNDepth.INFINITY);
                long[] revisions = update.run();
                return revisions != null && revisions.length > 0 ? revisions[0] : -1L;
            }
            deleteRecursively(workDir);
            Files.createDirectories(workDir.getParent());
            SvnCheckout checkout = factory.createCheckout();
            checkout.setSource(SvnTarget.fromURL(appendPath(rootUrl, path)));
            checkout.setSingleTarget(SvnTarget.fromFile(workDir.toFile()));
            checkout.setRevision(SVNRevision.HEAD);
            checkout.setDepth(SVNDepth.INFINITY);
            return checkout.run();
        } finally {
            factory.dispose();
        }
    }

    private static SvnOperationFactory buildOperationFactory(Credential credential) {
        SvnOperationFactory factory = new SvnOperationFactory();
        if (credential != null) {
            factory.setAuthenticationManager(BasicAuthenticationManager.newInstance(
                    credential.getUsername(), credential.getPassword().toCharArray()));
        }
        return factory;
    }

    private static SVNURL appendPath(SVNURL rootUrl, String path) throws SVNException {
        return StringUtils.hasText(path) ? rootUrl.appendPath(path, false) : rootUrl;
    }

    /** 工作副本已检出的 revision：副本/元数据缺失即缓存不可用（调用方回退远程拉取）。 */
    private static String resolveCachedRevision(Path workDir, Path metadataPath) {
        CacheMetadata metadata = readCacheMetadata(metadataPath);
        if (!StringUtils.hasText(metadata.revision) || !Files.isDirectory(workDir.resolve(".svn"))) {
            throw new SvnSourceService.LocalCacheUnavailableException("本地SVN源码缓存缺失");
        }
        return metadata.revision;
    }

    private SvnFetchOutcome packageWorkTree(Long projectId, Path uploadDir, Path workDir,
            SVNURL rootUrl, String path, boolean fetchDependencies, String revision) throws IOException {
        List<DependencyFetchFailureDTO> depFetchFailures = new ArrayList<>();
        if (fetchDependencies) {
            depFetchFailures = dependencyFetcher.fetchDependencies(workDir,
                    uploadDir.resolve(".dep-cache"));
        }
        String uuid = UUID.randomUUID().toString();
        String packageFilename = uuid + ".zip";
        Path zipPath = uploadDir.resolve(packageFilename);
        validateSourceSize(workDir);
        zipDirectory(workDir, zipPath, packageFilename);
        validateZipSize(zipPath, packageFilename);

        upsertFileInfo(projectId, uuid, packageFilename, zipPath, rootUrl, path,
                fileInfoService.getFileInfoByProjectId(projectId));
        writeCacheMetadataQuietly(uploadDir.resolve(CACHE_DIRECTORY_NAME).resolve(String.valueOf(projectId))
                .resolve(CACHE_METADATA_NAME),
                buildSourceKey(rootUrl, path, fetchDependencies), revision);
        return new SvnFetchOutcome(packageFilename, depFetchFailures);
    }

    private void upsertFileInfo(Long projectId, String fileUuid, String packageFilename, Path zipPath,
            SVNURL rootUrl, String path, Optional<FileInfo> existingFileInfo) throws IOException {
        FileInfo fileInfo = existingFileInfo.orElseGet(FileInfo::new);
        if (existingFileInfo.isPresent() && StringUtils.hasText(existingFileInfo.get().getFilePath())) {
            try {
                Files.deleteIfExists(Paths.get(existingFileInfo.get().getFilePath()));
            } catch (Exception ignored) {
            }
        }
        fileInfo.setProjectId(projectId);
        fileInfo.setFileUuid(fileUuid);
        fileInfo.setOriginalFilename(buildDisplayName(rootUrl, path));
        fileInfo.setFilePath(zipPath.toString());
        fileInfo.setFileType("application/zip");
        fileInfo.setFileSize(Files.size(zipPath));
        fileInfo.setContentSha256(FileContentHashUtil.sha256Hex(zipPath));
        fileInfoService.saveFileInfo(fileInfo);
    }

    private static String buildDisplayName(SVNURL rootUrl, String path) {
        String repoName = rootUrl.getPath() == null ? "svn" : rootUrl.getPath();
        int slash = repoName.lastIndexOf('/');
        if (slash >= 0 && slash < repoName.length() - 1) {
            repoName = repoName.substring(slash + 1);
        }
        if (repoName.isEmpty()) {
            repoName = rootUrl.getHost() == null ? "svn" : rootUrl.getHost();
        }
        return repoName + "-" + path.replace('/', '-') + ".zip";
    }

    private void validateSourceSize(Path workDir) throws IOException {
        long limitBytes = maxSourceSizeMb * MB;
        long sourceBytes = calculateSourceSize(workDir);
        if (sourceBytes > limitBytes) {
            throw new IllegalArgumentException("SVN源码目录过大，当前 "
                    + (sourceBytes / MB) + "MB，限制 " + maxSourceSizeMb + "MB");
        }
    }

    private void validateZipSize(Path zipPath, String key) throws IOException {
        long zipBytes = Files.size(zipPath);
        if (zipBytes > maxZipSizeMb * MB) {
            try {
                artifactStore.delete(key);
            } catch (IOException ignored) {
            }
            throw new IllegalArgumentException("SVN打包制品过大，当前 "
                    + (zipBytes / MB) + "MB，限制 " + maxZipSizeMb + "MB");
        }
    }

    private static long calculateSourceSize(Path workDir) throws IOException {
        try (Stream<Path> stream = Files.walk(workDir)) {
            return stream.filter(Files::isRegularFile)
                    .filter(path -> !path.toString().contains("/.svn/"))
                    .mapToLong(path -> {
                        try {
                            return Files.size(path);
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                    }).sum();
        }
    }

    private void zipDirectory(Path workDir, Path targetZip, String targetKey) throws IOException {
        try (ZipOutputStream zipOutputStream = new ZipOutputStream(artifactStore.openOutputStream(targetKey))) {
            Files.walk(workDir)
                    .filter(Files::isRegularFile)
                    .forEach(file -> {
                        String entryName = workDir.relativize(file).toString().replace('\\', '/');
                        if (entryName.equals(".svn") || entryName.startsWith(".svn/")) {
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

    private String buildSourceKey(SVNURL rootUrl, String path, boolean fetchDependencies) {
        MessageDigest digest = FileContentHashUtil.newDigest();
        digest.update(rootUrl.toString().getBytes(StandardCharsets.UTF_8));
        digest.update((byte) '\n');
        digest.update(path.getBytes(StandardCharsets.UTF_8));
        digest.update((byte) '\n');
        digest.update(("fetchDeps=" + fetchDependencies).getBytes(StandardCharsets.UTF_8));
        return FileContentHashUtil.toHex(digest.digest());
    }

    /** 复用短路判定：现有 FileInfo 仍指向有效包文件（url/path 未变场景）。 */
    private Optional<String> reusablePackageFilename(Optional<FileInfo> existingFileInfo,
            SVNURL rootUrl, String path) {
        if (!existingFileInfo.isPresent()) {
            return Optional.empty();
        }
        FileInfo fileInfo = existingFileInfo.get();
        if (!StringUtils.hasText(fileInfo.getFileUuid())
                || !StringUtils.hasText(fileInfo.getFilePath())) {
            return Optional.empty();
        }
        if (!buildDisplayName(rootUrl, path).equals(fileInfo.getOriginalFilename())) {
            return Optional.empty();
        }
        return Files.isRegularFile(Paths.get(fileInfo.getFilePath()))
                ? Optional.of(fileInfo.getFileUuid() + ".zip")
                : Optional.empty();
    }

    private static final class CacheMetadata {
        private final String sourceKey;
        private final String revision;

        private CacheMetadata(String sourceKey, String revision) {
            this.sourceKey = sourceKey;
            this.revision = revision;
        }

        private static CacheMetadata empty() {
            return new CacheMetadata(null, null);
        }

        private boolean matchesSourceKey(String expected) {
            return StringUtils.hasText(sourceKey) && sourceKey.equals(expected);
        }

        private boolean matches(String expectedSourceKey, String expectedRevision) {
            return matchesSourceKey(expectedSourceKey)
                    && StringUtils.hasText(revision) && revision.equals(expectedRevision);
        }
    }

    private static CacheMetadata readCacheMetadata(Path metadataPath) {
        if (!Files.isRegularFile(metadataPath)) {
            return CacheMetadata.empty();
        }
        Properties properties = new Properties();
        try (InputStream input = Files.newInputStream(metadataPath)) {
            properties.load(input);
            return new CacheMetadata(properties.getProperty("sourceKey"), properties.getProperty("revision"));
        } catch (Exception ex) {
            log.warn("Failed to read SVN source cache metadata: {}", metadataPath);
            return CacheMetadata.empty();
        }
    }

    private static void writeCacheMetadata(Path metadataPath, String sourceKey, String revision)
            throws IOException {
        Files.createDirectories(metadataPath.getParent());
        Properties properties = new Properties();
        properties.setProperty("sourceKey", sourceKey != null ? sourceKey : "");
        properties.setProperty("revision", revision != null ? revision : "");
        try (OutputStream output = Files.newOutputStream(metadataPath)) {
            properties.store(output, "SVN source cache metadata");
        }
    }

    private static void writeCacheMetadataQuietly(Path metadataPath, String sourceKey, String revision) {
        try {
            writeCacheMetadata(metadataPath, sourceKey, revision);
        } catch (IOException ex) {
            log.warn("Failed to persist SVN source cache metadata (next fetch will repackage): {} ({})",
                    metadataPath, ex.getMessage());
        }
    }

    private static void deleteRecursively(Path path) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try (Stream<Path> stream = Files.walk(path)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }
}
