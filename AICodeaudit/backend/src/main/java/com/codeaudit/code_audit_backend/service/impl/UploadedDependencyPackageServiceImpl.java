package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import java.util.List;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.UploadedDependencyPackageService;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import com.codeaudit.code_audit_backend.utils.SafeZipExtractor;
import com.codeaudit.common.artifact.ArtifactStore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * 上传包依赖拉取：与 Git 拉取链路同口径的"解压→拉依赖→重打包→换 uuid→同步 FileInfo"。
 * 只处理 zip（rar/jar/war 无源码清单可拉）；源包哈希+开关构成缓存键，
 * 未变化时复用既有加工品；开关关闭时还原源上传包并清理加工品。
 * 重打包必须换 uuid 并更新 FileInfo 的 size/contentSha256，否则扫描期完整性校验会拦截。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class UploadedDependencyPackageServiceImpl implements UploadedDependencyPackageService {

    private static final String CACHE_DIRECTORY_NAME = ".dep-package-cache";
    private static final String CACHE_METADATA_NAME = "source.properties";
    private static final String CACHE_WORK_DIR = "work";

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
    public ProcessOutcome ensureProcessed(Long projectId, String fileUuidWithExtension, boolean fetchDependencies) {
        if (projectId == null || !StringUtils.hasText(fileUuidWithExtension)) {
            return new ProcessOutcome(fileUuidWithExtension, null);
        }
        String filename = fileUuidWithExtension.trim();
        if (!filename.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            // rar/jar/war 等无源码清单可拉，原样返回
            log.info("Uploaded package dependency fetch skipped (not zip): {}", filename);
            return new ProcessOutcome(filename, null);
        }
        Object projectLock = projectLocks.computeIfAbsent(projectId, ignored -> new Object());
        synchronized (projectLock) {
            Path uploadDir = Paths.get(uploadFilePath);
            Path sourcePath = uploadDir.resolve(filename).normalize();
            if (!Files.isRegularFile(sourcePath)) {
                log.warn("Uploaded package missing, skip dependency fetch: {}", sourcePath);
                return new ProcessOutcome(filename, null);
            }
            Path cacheDir = uploadDir.resolve(CACHE_DIRECTORY_NAME).resolve(String.valueOf(projectId));
            Path metadataPath = cacheDir.resolve(CACHE_METADATA_NAME);
            PackageMetadata metadata = readMetadata(metadataPath);

            // 前端回显会把加工品当输入传回；还原为源包视角
            String effectiveSource = filename;
            if (metadata != null && filename.equals(metadata.processedFile)
                    && StringUtils.hasText(metadata.sourceFile)) {
                effectiveSource = metadata.sourceFile;
            }
            Path effectiveSourcePath = uploadDir.resolve(effectiveSource).normalize();

            if (!fetchDependencies) {
                return restoreSourcePackage(projectId, cacheDir, metadataPath, metadata,
                        effectiveSource, effectiveSourcePath, filename);
            }
            return processPackage(projectId, uploadDir, cacheDir, metadataPath, metadata,
                    effectiveSource, effectiveSourcePath);
        }
    }

    private ProcessOutcome restoreSourcePackage(Long projectId, Path cacheDir, Path metadataPath,
            PackageMetadata metadata, String effectiveSource, Path effectiveSourcePath,
            String inputFilename) {
        if (metadata == null || !StringUtils.hasText(metadata.processedFile)
                || !Files.isRegularFile(effectiveSourcePath)) {
            // 从未加工过或源包已不在：输入即终态
            return new ProcessOutcome(effectiveSource, null);
        }
        try {
            // FileInfo 回指源包，扫描完整性校验按源包口径
            upsertFileInfo(projectId,
                    stripExtension(effectiveSource),
                    metadata.sourceOriginalName != null ? metadata.sourceOriginalName : effectiveSource,
                    effectiveSourcePath);
            deleteArtifactQuietly(metadata.processedFile);
            writeMetadata(metadataPath, effectiveSource,
                    metadata.sourceOriginalName, FileContentHashUtil.sha256Hex(effectiveSourcePath),
                    false, null);
            log.info("Uploaded package restored to source projectId={} source={}", projectId, effectiveSource);
            return new ProcessOutcome(effectiveSource, null);
        } catch (Exception ex) {
            log.warn("Restore source package failed projectId={}: {}", projectId, ex.getMessage());
            return new ProcessOutcome(inputFilename, null);
        }
    }

    private ProcessOutcome processPackage(Long projectId, Path uploadDir, Path cacheDir, Path metadataPath,
            PackageMetadata metadata, String effectiveSource, Path effectiveSourcePath) {
        try {
            String sourceSha256 = FileContentHashUtil.sha256Hex(effectiveSourcePath);
            if (metadata != null && metadata.pull
                    && effectiveSource.equals(metadata.sourceFile)
                    && sourceSha256.equals(metadata.sourceSha256)
                    && StringUtils.hasText(metadata.processedFile)
                    && Files.isRegularFile(uploadDir.resolve(metadata.processedFile))) {
                log.info("Uploaded package dependencies unchanged, reuse processed artifact projectId={}", projectId);
                return new ProcessOutcome(metadata.processedFile, readStoredFailures(metadataPath));
            }

            Path workDir = cacheDir.resolve(CACHE_WORK_DIR);
            SafeZipExtractor.deleteRecursively(workDir);
            Files.createDirectories(cacheDir);
            SafeZipExtractor.extract(effectiveSourcePath, workDir);

            // 解压后目录大小即包内容大小，先行校验避免拉取后才发现超限
            validateDirectorySize(workDir);
            List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> depFailures =
                    dependencyFetcher.fetchDependencies(workDir, uploadDir.resolve(".dep-cache"));
            validateDirectorySize(workDir);

            String uuid = UUID.randomUUID().toString();
            String processedFile = uuid + ".zip";
            Path processedPath = uploadDir.resolve(processedFile);
            zipDirectory(workDir, processedFile);
            validateZipSize(processedPath, processedFile);

            String sourceOriginalName = resolveSourceOriginalName(projectId, effectiveSource);
            upsertFileInfo(projectId, uuid,
                    appendDepsSuffix(sourceOriginalName), processedPath);
            if (metadata != null && StringUtils.hasText(metadata.processedFile)
                    && !metadata.processedFile.equals(processedFile)) {
                deleteArtifactQuietly(metadata.processedFile);
            }
            // 元数据仅是复用键；FileInfo 已换新后此处失败若上抛，保存软路径会保留旧 uuid 造成指向不一致
            try {
                writeMetadata(metadataPath, effectiveSource, sourceOriginalName, sourceSha256, true, processedFile);
            } catch (IOException ex) {
                log.warn("Failed to persist package metadata (next save will reprocess): {} ({})",
                        metadataPath, ex.getMessage());
            }
            log.info("Uploaded package dependencies fetched projectId={} source={} processed={}",
                    projectId, effectiveSource, processedFile);
            writeStoredFailures(metadataPath, depFailures);
            return new ProcessOutcome(processedFile, depFailures);
        } catch (IOException ex) {
            throw new IllegalStateException("上传包依赖拉取失败: " + ex.getMessage(), ex);
        } finally {
            SafeZipExtractor.deleteRecursively(cacheDir.resolve(CACHE_WORK_DIR));
        }
    }

    private String resolveSourceOriginalName(Long projectId, String effectiveSource) {
        Optional<FileInfo> existing = fileInfoService.getFileInfoByProjectId(projectId);
        if (existing.isPresent() && StringUtils.hasText(existing.get().getOriginalFilename())
                && !effectiveSource.equals(existing.get().getOriginalFilename())) {
            return existing.get().getOriginalFilename();
        }
        return effectiveSource;
    }

    private void upsertFileInfo(Long projectId, String fileUuid, String originalFilename, Path artifactPath)
            throws IOException {
        Optional<FileInfo> existing = fileInfoService.getFileInfoByProjectId(projectId);
        FileInfo fileInfo = existing.orElseGet(FileInfo::new);
        if (existing.isPresent() && StringUtils.hasText(existing.get().getFilePath())
                && !artifactPath.toString().equals(existing.get().getFilePath())) {
            try {
                Files.deleteIfExists(Paths.get(existing.get().getFilePath()));
            } catch (Exception ignored) {
            }
        }
        fileInfo.setProjectId(projectId);
        fileInfo.setFileUuid(fileUuid);
        fileInfo.setOriginalFilename(originalFilename);
        fileInfo.setFilePath(artifactPath.toString());
        fileInfo.setFileType("application/zip");
        fileInfo.setFileSize(Files.size(artifactPath));
        fileInfo.setContentSha256(FileContentHashUtil.sha256Hex(artifactPath));
        fileInfoService.saveFileInfo(fileInfo);
    }

    private void zipDirectory(Path sourceDir, String targetKey) throws IOException {
        // 写经 ArtifactStore（local=本地；s3=写穿对象存储+本地缓存），close 即完成上传
        try (ZipOutputStream zipOutputStream = new ZipOutputStream(artifactStore.openOutputStream(targetKey))) {
            Files.walk(sourceDir)
                    .filter(Files::isRegularFile)
                    .forEach(file -> {
                        Path relative = sourceDir.relativize(file);
                        String entryName = relative.toString().replace('\\', '/');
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

    private void validateDirectorySize(Path workDir) throws IOException {
        long limitBytes = Math.max(1L, maxSourceSizeMb) * 1024L * 1024L;
        long totalBytes;
        try (Stream<Path> stream = Files.walk(workDir)) {
            totalBytes = stream.filter(Files::isRegularFile).mapToLong(path -> {
                try {
                    return Files.size(path);
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            }).sum();
        }
        if (totalBytes > limitBytes) {
            throw new IllegalArgumentException("依赖拉取后包内容过大，当前 "
                    + toMb(totalBytes) + "MB，限制 " + maxSourceSizeMb + "MB");
        }
    }

    private void validateZipSize(Path zipPath, String key) throws IOException {
        long limitBytes = Math.max(1L, maxZipSizeMb) * 1024L * 1024L;
        if (Files.size(zipPath) > limitBytes) {
            try {
                artifactStore.delete(key);
            } catch (IOException ignored) {
            }
            throw new IllegalArgumentException("依赖拉取后制品过大，当前 "
                    + toMb(Files.size(zipPath)) + "MB，限制 " + maxZipSizeMb + "MB");
        }
    }

    private static long toMb(long bytes) {
        return (long) Math.ceil(bytes / 1024D / 1024D);
    }

    private static String stripExtension(String filename) {
        int dot = filename.lastIndexOf('.');
        return dot > 0 ? filename.substring(0, dot) : filename;
    }

    private static String appendDepsSuffix(String originalName) {
        if (!StringUtils.hasText(originalName)) {
            return "uploaded-deps.zip";
        }
        String trimmed = originalName.trim();
        int dot = trimmed.lastIndexOf('.');
        String base = dot > 0 ? trimmed.substring(0, dot) : trimmed;
        return base + "-deps.zip";
    }

    private PackageMetadata readMetadata(Path metadataPath) {
        if (!Files.isRegularFile(metadataPath)) {
            return null;
        }
        Properties properties = new Properties();
        try (java.io.InputStream input = Files.newInputStream(metadataPath)) {
            properties.load(input);
            return new PackageMetadata(
                    properties.getProperty("sourceFile"),
                    properties.getProperty("sourceOriginalName"),
                    properties.getProperty("sourceSha256"),
                    Boolean.parseBoolean(properties.getProperty("pull")),
                    properties.getProperty("processedFile"));
        } catch (Exception ex) {
            log.warn("Failed to read dependency package metadata: {}", metadataPath);
            return null;
        }
    }

    private void writeMetadata(Path metadataPath, String sourceFile, String sourceOriginalName,
            String sourceSha256, boolean pull, String processedFile) throws IOException {
        Files.createDirectories(metadataPath.getParent());
        Properties properties = new Properties();
        properties.setProperty("sourceFile", sourceFile != null ? sourceFile : "");
        properties.setProperty("sourceOriginalName", sourceOriginalName != null ? sourceOriginalName : "");
        properties.setProperty("sourceSha256", sourceSha256 != null ? sourceSha256 : "");
        properties.setProperty("pull", String.valueOf(pull));
        properties.setProperty("processedFile", processedFile != null ? processedFile : "");
        try (OutputStream output = Files.newOutputStream(metadataPath)) {
            properties.store(output, "Uploaded package dependency fetch metadata");
        }
    }

    private void deleteArtifactQuietly(String filename) {
        if (!StringUtils.hasText(filename)) {
            return;
        }
        try {
            artifactStore.delete(filename);
        } catch (Exception ex) {
            log.warn("Delete stale artifact failed: {} ({})", filename, ex.getMessage());
        }
    }

    private static final class PackageMetadata {
        private final String sourceFile;
        private final String sourceOriginalName;
        private final String sourceSha256;
        private final boolean pull;
        private final String processedFile;

        private PackageMetadata(String sourceFile, String sourceOriginalName, String sourceSha256,
                boolean pull, String processedFile) {
            this.sourceFile = sourceFile;
            this.sourceOriginalName = sourceOriginalName;
            this.sourceSha256 = sourceSha256;
            this.pull = pull;
            this.processedFile = processedFile;
        }
    }

    /** 复用加工品时读取上次尽力拉取的失败明细（dep-fetch-failures.json）。 */
    private List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> readStoredFailures(Path metadataPath) {
        Path failuresPath = metadataPath.resolveSibling("dep-fetch-failures.json");
        if (!Files.isRegularFile(failuresPath)) {
            return java.util.Collections.emptyList();
        }
        try {
            String json = new String(Files.readAllBytes(failuresPath), java.nio.charset.StandardCharsets.UTF_8);
            com.alibaba.fastjson2.TypeReference<List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>> type =
                    new com.alibaba.fastjson2.TypeReference<List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>>() {
                    };
            List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> parsed =
                    com.alibaba.fastjson2.JSON.parseObject(json, type);
            return parsed != null ? parsed : java.util.Collections.<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>emptyList();
        } catch (Exception ex) {
            return java.util.Collections.emptyList();
        }
    }

    /** 尽力拉取失败明细持久化（复用加工品时可回放；失败不阻断）。 */
    private void writeStoredFailures(Path metadataPath,
            List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> failures) {
        Path failuresPath = metadataPath.resolveSibling("dep-fetch-failures.json");
        try {
            if (failures == null || failures.isEmpty()) {
                Files.deleteIfExists(failuresPath);
                return;
            }
            Files.write(failuresPath,
                    com.alibaba.fastjson2.JSON.toJSONString(failures).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException ex) {
            log.warn("Failed to persist dependency fetch failures: {} ({})", failuresPath, ex.getMessage());
        }
    }
}
