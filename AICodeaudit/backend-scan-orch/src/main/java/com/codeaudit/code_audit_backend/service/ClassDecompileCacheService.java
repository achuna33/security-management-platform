package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.Comparator;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;

@Service
@Slf4j
public class ClassDecompileCacheService {

    private static final String EMPTY_ARTIFACT = "-";

    /** T2/TODO-148：单条反编译产物落盘上限（防病态大类撑爆磁盘）。 */
    private static final int PERSIST_MAX_ENTRY_BYTES = 2 * 1024 * 1024;

    private final Cache<String, String> cache;

    /** T2/TODO-148：跨扫描持久缓存目录（内容寻址，键即 sha256 组合，失效即内容变更）；null=关闭。 */
    private final Path persistentDir;
    private final long persistentMaxEntries;
    private final AtomicLong persistentWrites = new AtomicLong();

    public ClassDecompileCacheService(
            @Value("${scan.decompile.cache.max-size:4096}") long maxSize) {
        this(maxSize, "", 0L, "./uploads");
    }

    @org.springframework.beans.factory.annotation.Autowired
    public ClassDecompileCacheService(
            @Value("${scan.decompile.cache.max-size:4096}") long maxSize,
            @Value("${scan.decompile.cache.persistent-dir:auto}") String persistentDir,
            @Value("${scan.decompile.cache.persistent-max-entries:200000}") long persistentMaxEntries,
            @Value("${uploadFilePath:./uploads}") String uploadFilePath) {
        long normalized = maxSize < 256 ? 256 : maxSize;
        this.cache = Caffeine.newBuilder()
                .maximumSize(normalized)
                .build();
        this.persistentDir = resolvePersistentDir(persistentDir, uploadFilePath);
        this.persistentMaxEntries = persistentMaxEntries;
        if (this.persistentDir != null) {
            log.info("反编译持久缓存启用 dir={} maxEntries={}", this.persistentDir, persistentMaxEntries);
        }
    }

    /** "auto"=uploadFilePath/decompile-cache（部署卷内，容器重建不丢）；空串=关闭；其余按配置路径。 */
    private static Path resolvePersistentDir(String configured, String uploadFilePath) {
        if (configured == null || configured.trim().isEmpty()) {
            return null;
        }
        if ("auto".equals(configured.trim())) {
            String uploads = uploadFilePath == null || uploadFilePath.trim().isEmpty()
                    ? "./uploads" : uploadFilePath.trim();
            return Paths.get(uploads, "decompile-cache");
        }
        return Paths.get(configured.trim());
    }

    public String getOrDecompile(String artifactKey, String entryName, byte[] classBytes) {
        return getOrDecompile(
                artifactKey, entryName, classBytes, Collections.<String, byte[]>emptyMap());
    }

    public String getOrDecompile(String artifactKey,
                                 String entryName,
                                 byte[] classBytes,
                                 Map<String, byte[]> companionClasses) {
        return getOrDecompile(artifactKey, entryName, classBytes, companionClasses, null);
    }

    /**
     * TODO-140：带归档类查找的反编译缓存——键追加 |ctx 与无上下文结果隔离
     * （旧键可能缓存了 NoClassDefFoundError 时代的「// 反编译失败」占位）。
     */
    public String getOrDecompile(String artifactKey,
                                 String entryName,
                                 byte[] classBytes,
                                 Map<String, byte[]> companionClasses,
                                 java.util.function.Function<String, byte[]> archiveClassLookup) {
        if (classBytes == null || classBytes.length == 0) {
            return null;
        }
        Map<String, byte[]> companions = companionClasses == null
                ? Collections.<String, byte[]>emptyMap()
                : companionClasses;
        String cacheKey = buildCacheKey(artifactKey, entryName, classBytes, companions)
                + (archiveClassLookup != null ? "|ctx" : "");
        final java.util.function.Function<String, byte[]> lookup = archiveClassLookup;
        return cache.get(cacheKey, key -> {
            // T2/TODO-148：先查持久层（跨扫描/跨重启复用），未命中再反编译并落盘
            String persisted = persistentLoad(cacheKey);
            if (persisted != null) {
                return persisted;
            }
            String fresh = lookup != null
                    ? doDecompile(classBytes, entryName, companions, lookup)
                    : doDecompile(classBytes, entryName, companions);
            persistentStore(cacheKey, fresh);
            return fresh;
        });
    }

    String buildCacheKey(String artifactKey, String entryName, byte[] classBytes) {
        return buildCacheKey(
                artifactKey, entryName, classBytes, Collections.<String, byte[]>emptyMap());
    }

    String buildCacheKey(String artifactKey,
                         String entryName,
                         byte[] classBytes,
                         Map<String, byte[]> companionClasses) {
        String resolvedArtifact = artifactKey == null || artifactKey.trim().isEmpty()
                ? EMPTY_ARTIFACT
                : artifactKey.trim();
        String resolvedEntry = entryName == null ? "" : entryName.trim();
        StringBuilder key = new StringBuilder()
                .append(resolvedArtifact)
                .append('|')
                .append(resolvedEntry)
                .append('|')
                .append(sha256Hex(classBytes));
        if (companionClasses != null && !companionClasses.isEmpty()) {
            TreeMap<String, byte[]> sorted = new TreeMap<String, byte[]>(companionClasses);
            for (Map.Entry<String, byte[]> companion : sorted.entrySet()) {
                key.append('|')
                        .append(companion.getKey())
                        .append(':')
                        .append(sha256Hex(companion.getValue()));
            }
        }
        return key.toString();
    }

    protected String doDecompile(byte[] classBytes, String entryName) {
        return FileUploadController.decompileClassFile(classBytes, entryName);
    }

    protected String doDecompile(byte[] classBytes,
                                 String entryName,
                                 Map<String, byte[]> companionClasses) {
        if (companionClasses == null || companionClasses.isEmpty()) {
            return doDecompile(classBytes, entryName);
        }
        return FileUploadController.decompileClassFile(classBytes, entryName, companionClasses);
    }

    /** TODO-140：带归档类查找的执行变体（见 getOrDecompile 五参重载）。 */
    protected String doDecompile(byte[] classBytes,
                                 String entryName,
                                 Map<String, byte[]> companionClasses,
                                 java.util.function.Function<String, byte[]> archiveClassLookup) {
        return FileUploadController.decompileClassFile(classBytes, entryName, companionClasses, archiveClassLookup);
    }

    // ---- T2/TODO-148：持久层（内容寻址文件缓存，全部失败容错不阻断） ----

    private Path persistentFileFor(String cacheKey) {
        if (persistentDir == null) {
            return null;
        }
        String fileKey = sha256Hex(cacheKey.getBytes(StandardCharsets.UTF_8));
        return persistentDir.resolve(fileKey.substring(0, 2)).resolve(fileKey + ".java");
    }

    String persistentLoad(String cacheKey) {
        Path file = persistentFileFor(cacheKey);
        if (file == null) {
            return null;
        }
        try {
            byte[] bytes = Files.readAllBytes(file);
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (IOException missed) {
            return null;
        }
    }

    void persistentStore(String cacheKey, String content) {
        Path file = persistentFileFor(cacheKey);
        if (file == null || content == null || content.isEmpty()
                || content.length() > PERSIST_MAX_ENTRY_BYTES) {
            return;
        }
        try {
            if (Files.exists(file)) {
                return;
            }
            Files.createDirectories(file.getParent());
            Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
            Files.write(tmp, content.getBytes(StandardCharsets.UTF_8));
            Files.move(tmp, file, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception storeFailure) {
            // 持久层是纯加速件，任何 IO 问题都不得影响扫描
            log.debug("反编译持久缓存写入失败（忽略）: {}", storeFailure.getMessage());
            return;
        }
        maintainPersistentCap();
    }

    /** 条目数软上限：每 2048 次写入抽查一次，超限按 mtime 淘汰最旧。 */
    private void maintainPersistentCap() {
        long writes = persistentWrites.incrementAndGet();
        if (persistentMaxEntries <= 0 || writes % 2048L != 0L || persistentDir == null) {
            return;
        }
        try {
            java.util.List<Path> files = new java.util.ArrayList<Path>();
            Files.walk(persistentDir).filter(Files::isRegularFile).forEach(files::add);
            if (files.size() <= persistentMaxEntries) {
                return;
            }
            files.sort(Comparator.comparingLong(p -> {
                try {
                    return Files.getLastModifiedTime(p).toMillis();
                } catch (IOException e) {
                    return 0L;
                }
            }));
            int toDelete = (int) (files.size() - (long) (persistentMaxEntries * 0.9));
            for (int i = 0; i < toDelete; i++) {
                try {
                    Files.deleteIfExists(files.get(i));
                } catch (IOException ignored) {
                    // 尽力而为
                }
            }
            log.info("反编译持久缓存容量维护 entries={} cap={} deleted={}",
                    files.size(), persistentMaxEntries, toDelete);
        } catch (Exception maintenanceFailure) {
            log.debug("反编译持久缓存容量维护失败（忽略）: {}", maintenanceFailure.getMessage());
        }
    }

    private String sha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(bytes);
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            log.warn("计算反编译缓存键失败: {}", e.getMessage());
            return String.valueOf(java.util.Arrays.hashCode(bytes));
        }
    }
}
