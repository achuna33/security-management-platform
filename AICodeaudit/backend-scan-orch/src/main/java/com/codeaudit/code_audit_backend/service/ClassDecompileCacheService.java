package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.MessageDigest;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

@Service
@Slf4j
public class ClassDecompileCacheService {

    private static final String EMPTY_ARTIFACT = "-";

    private final Cache<String, String> cache;

    public ClassDecompileCacheService(
            @Value("${scan.decompile.cache.max-size:4096}") long maxSize) {
        long normalized = maxSize < 256 ? 256 : maxSize;
        this.cache = Caffeine.newBuilder()
                .maximumSize(normalized)
                .build();
    }

    public String getOrDecompile(String artifactKey, String entryName, byte[] classBytes) {
        return getOrDecompile(
                artifactKey, entryName, classBytes, Collections.<String, byte[]>emptyMap());
    }

    public String getOrDecompile(String artifactKey,
                                 String entryName,
                                 byte[] classBytes,
                                 Map<String, byte[]> companionClasses) {
        if (classBytes == null || classBytes.length == 0) {
            return null;
        }
        Map<String, byte[]> companions = companionClasses == null
                ? Collections.<String, byte[]>emptyMap()
                : companionClasses;
        String cacheKey = buildCacheKey(artifactKey, entryName, classBytes, companions);
        return cache.get(cacheKey, key -> doDecompile(classBytes, entryName, companions));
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
        return cache.get(cacheKey, key -> doDecompile(classBytes, entryName, companions, lookup));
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
