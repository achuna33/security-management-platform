package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.MessageDigest;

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
        if (classBytes == null || classBytes.length == 0) {
            return null;
        }
        String cacheKey = buildCacheKey(artifactKey, entryName, classBytes);
        return cache.get(cacheKey, key -> doDecompile(classBytes, entryName));
    }

    String buildCacheKey(String artifactKey, String entryName, byte[] classBytes) {
        String resolvedArtifact = artifactKey == null || artifactKey.trim().isEmpty()
                ? EMPTY_ARTIFACT
                : artifactKey.trim();
        String resolvedEntry = entryName == null ? "" : entryName.trim();
        return resolvedArtifact + "|" + resolvedEntry + "|" + sha256Hex(classBytes);
    }

    protected String doDecompile(byte[] classBytes, String entryName) {
        return FileUploadController.decompileClassFile(classBytes, entryName);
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
