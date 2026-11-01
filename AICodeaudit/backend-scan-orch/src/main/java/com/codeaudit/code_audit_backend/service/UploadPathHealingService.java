package com.codeaudit.code_audit_backend.service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.codeaudit.code_audit_backend.utils.UploadPathSecurity;
import com.codeaudit.common.artifact.ArtifactMigrationUtils;
import com.codeaudit.common.artifact.ArtifactStore;

/**
 * 上传制品路径解析（带漂移自愈，M1）。
 *
 * <p>历史问题：{@code uploadFilePath} 默认 {@code ${user.dir}/uploads/} 随进程启动目录
 * 漂移——同一制品可能上传于 {@code backend/uploads/}、读取时进程却在仓库根启动，导致
 * {@code "Jar file not found"} 类 400。本服务在保持既有安全解析
 * （{@link UploadPathSecurity} 穿越防护 + {@link ArtifactStore} 物化桥）与
 * "缺失时返回规范路径由调用方判存在"语义不变的前提下，于规范根缺失时按序回源：
 *
 * <ol>
 * <li>数据库记录的原始绝对路径（file_info.file_path，上传时落库，跨启动目录漂移的
 * 权威锚点；文件名必须与请求一致，防止被篡改的记录指向任意系统文件）；</li>
 * <li>legacy 候选目录（{@code uploadFilePathLegacyCandidates} 显式配置 +
 * 自动补充 {@code ${user.dir}/uploads} 历史默认根）。</li>
 * </ol>
 *
 * <p>命中后经 {@link ArtifactMigrationUtils} 迁入规范根（local 原子 move / s3 写穿），
 * 后续读取全部命中快路径，存储随时间收敛到单一根目录。并发迁移按文件名加锁去重。
 */
@Service
public class UploadPathHealingService {

    private static final Logger log = LoggerFactory.getLogger(UploadPathHealingService.class);

    private final ArtifactStore artifactStore;
    private final String uploadFilePath;
    private final FileInfoService fileInfoService;
    private final List<Path> legacyRoots;
    private final ConcurrentHashMap<String, Object> perFileLocks = new ConcurrentHashMap<>();

    @Autowired
    public UploadPathHealingService(ArtifactStore artifactStore,
            @Value("${uploadFilePath:}") String uploadFilePath,
            @Value("${uploadFilePathLegacyCandidates:}") String legacyCandidates,
            FileInfoService fileInfoService) {
        this.artifactStore = artifactStore;
        this.uploadFilePath = (uploadFilePath == null || uploadFilePath.trim().isEmpty())
                ? Paths.get(System.getProperty("user.dir"), "uploads").toString()
                : uploadFilePath;
        this.fileInfoService = fileInfoService;
        this.legacyRoots = buildLegacyRoots(legacyCandidates);
    }

    /** 生效的规范上传根（绝对化）。 */
    public Path canonicalRoot() {
        return Paths.get(uploadFilePath).toAbsolutePath().normalize();
    }

    /** legacy 候选目录（调试/启动日志用）。 */
    public List<Path> legacyRoots() {
        return legacyRoots;
    }

    /**
     * 解析上传制品的规范本地路径；规范根缺失时尝试回源迁移。
     *
     * @return 规范路径；自愈失败时为不存在的规范路径（调用方判存在后走既有业务错误）
     */
    public Path resolve(String filename) throws IOException {
        Path root = canonicalRoot();
        Path resolved = UploadPathSecurity.resolveUnderUploadRoot(uploadFilePath, filename);
        String key = root.relativize(resolved).toString().replace('\\', '/');
        Path canonical = artifactStore.toLocalPath(key);
        if (Files.isRegularFile(canonical)) {
            return canonical;
        }
        // 裸 UUID 兼容：project_configs 历史数据只存 UUID 不带上传扩展名（如 26b36011-….zip 落库为
        // 26b36011-…），按原名解析必 400「Jar file not found」。与 ProjectArchiveSession.resolveArtifactPath
        // 同款回退：先扫规范根内 "<uuid>." 前缀的真实制品；再经 ArtifactStore 探测常见归档扩展名
        // （s3 模式规范根本地目录无文件，exists 命中后由 toLocalPath 回源物化）。
        // 仅在原名未命中时生效，不改写入语义、不迁移改名——读取方要的就是归档原件。
        Path probed = probeExtensionVariant(root, filename, key);
        if (probed != null) {
            return probed;
        }
        Object lock = perFileLocks.computeIfAbsent(filename, k -> new Object());
        synchronized (lock) {
            if (Files.isRegularFile(canonical)) {
                return canonical;
            }
            Path probedUnderLock = probeExtensionVariant(root, filename, key);
            if (probedUnderLock != null) {
                return probedUnderLock;
            }
            heal(filename, key, canonical);
            return canonical;
        }
    }

    private static final String[] PROBE_EXTENSIONS = {".zip", ".jar", ".war"};

    /**
     * 扩展名探测：①规范根目录 "{@code <filename>.}" 前缀扫描（本地模式覆盖任意扩展名）；
     * ②ArtifactStore 常见归档扩展名 exists 探测（s3 模式经 toLocalPath 回源物化）。
     */
    private Path probeExtensionVariant(Path root, String filename, String key) {
        if (Files.isDirectory(root)) {
            final String prefix = filename.endsWith(".") ? filename : filename + ".";
            try (java.nio.file.DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
                for (Path candidate : stream) {
                    if (Files.isRegularFile(candidate)
                            && candidate.getFileName().toString().startsWith(prefix)) {
                        log.debug("裸 UUID 扩展名探测命中(目录扫描): {} -> {}", filename, candidate);
                        return candidate;
                    }
                }
            } catch (IOException e) {
                log.debug("扩展名探测失败(回退原语义): filename={}: {}", filename, e.getMessage());
            }
        }
        int dot = filename.lastIndexOf('.');
        if (dot >= 0) {
            return null;
        }
        for (String ext : PROBE_EXTENSIONS) {
            String variantKey = key + ext;
            try {
                if (artifactStore.exists(variantKey)) {
                    Path variant = artifactStore.toLocalPath(variantKey);
                    if (Files.isRegularFile(variant)) {
                        log.debug("裸 UUID 扩展名探测命中({}): {} -> {}", ext, filename, variant);
                        return variant;
                    }
                }
            } catch (Exception e) {
                log.debug("扩展名探测 {} 失败(跳过): filename={}: {}", ext, filename, e.getMessage());
            }
        }
        return null;
    }

    private void heal(String filename, String key, Path canonical) {
        for (Path candidate : candidates(filename)) {
            if (!Files.isRegularFile(candidate)) {
                continue;
            }
            if (ArtifactMigrationUtils.migrateInto(artifactStore, key, candidate, log)
                    && Files.isRegularFile(canonical)) {
                log.warn("上传制品回源迁移完成: {} -> {}", candidate, canonical);
                return;
            }
        }
    }

    /** 回源候选：DB 记录路径在前（权威），legacy 目录在后。 */
    private List<Path> candidates(String filename) {
        List<Path> result = new ArrayList<>();
        try {
            String uuid = filename.contains(".")
                    ? filename.substring(0, filename.lastIndexOf('.'))
                    : filename;
            fileInfoService.getFileInfoByUuid(uuid).ifPresent(info -> {
                String recorded = info.getFilePath();
                if (recorded == null || recorded.trim().isEmpty()) {
                    return;
                }
                Path recordedPath = Paths.get(recorded.trim());
                if (recordedPath.isAbsolute()
                        && filename.equals(recordedPath.getFileName().toString())) {
                    result.add(recordedPath.normalize());
                }
            });
        } catch (Exception e) {
            log.debug("查询制品落库路径失败(跳过该回源候选): filename={}: {}", filename, e.getMessage());
        }
        for (Path dir : legacyRoots) {
            Path candidate = dir.resolve(filename).normalize();
            if (candidate.startsWith(dir)) {
                result.add(candidate);
            }
        }
        return result;
    }

    private List<Path> buildLegacyRoots(String configured) {
        Map<Path, Path> roots = new LinkedHashMap<>();
        Path canonical = canonicalRoot();
        addLegacyRoot(roots, canonical, Paths.get(System.getProperty("user.dir"), "uploads"));
        if (configured != null && !configured.trim().isEmpty()) {
            for (String entry : configured.split(",")) {
                if (!entry.trim().isEmpty()) {
                    addLegacyRoot(roots, canonical, Paths.get(entry.trim()));
                }
            }
        }
        return new ArrayList<>(roots.values());
    }

    private static void addLegacyRoot(Map<Path, Path> roots, Path canonical, Path candidate) {
        Path normalized = candidate.toAbsolutePath().normalize();
        if (!normalized.equals(canonical)) {
            roots.putIfAbsent(normalized, normalized);
        }
    }
}
