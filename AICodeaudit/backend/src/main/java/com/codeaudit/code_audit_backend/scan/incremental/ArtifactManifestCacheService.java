package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.model.ArtifactManifestCache;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.ArtifactManifestCacheRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
@Slf4j
public class ArtifactManifestCacheService {

    private static final int MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024;
    private static final Pattern SHA256_PATTERN = Pattern.compile("[0-9a-f]{64}");

    private final ArtifactManifestCacheRepository cacheRepository;
    private final ArtifactManifestService artifactManifestService;
    private final ObjectMapper objectMapper;
    private final IncrementalScanRuntimeMetrics runtimeMetrics;

    @Transactional
    public int deleteExpired(int retentionDays) {
        int normalizedDays = Math.max(1, retentionDays);
        return cacheRepository.deleteUpdatedBefore(LocalDateTime.now().minusDays(normalizedDays));
    }

    public Optional<Map<String, String>> loadCached(AuditTask task, List<String> blackList) {
        String artifactSha256 = artifactSha256(task);
        if (artifactSha256 == null) {
            runtimeMetrics.recordManifestSkipped();
            return Optional.empty();
        }
        String profileKey = artifactManifestService.cacheProfileKey(blackList);
        Optional<ArtifactManifestCache> cached =
                cacheRepository.findByArtifactSha256AndProfileKey(artifactSha256, profileKey);
        if (!cached.isPresent()) {
            runtimeMetrics.recordManifestMiss();
            return Optional.empty();
        }
        try {
            Map<String, String> manifest = decode(cached.get().getManifestPayload());
            Integer expectedCount = cached.get().getEntryCount();
            if (expectedCount != null && expectedCount.intValue() != manifest.size()) {
                throw new IOException("manifest entry count mismatch");
            }
            log.debug("Manifest cache hit taskId={} artifactSha256={} entries={}",
                    task != null ? task.getId() : null, artifactSha256, manifest.size());
            runtimeMetrics.recordManifestHit();
            return Optional.of(manifest);
        } catch (Exception ex) {
            runtimeMetrics.recordManifestCorrupt();
            runtimeMetrics.recordManifestMiss();
            log.warn("Manifest cache decode failed artifactSha256={}: {}", artifactSha256, ex.getMessage());
            try {
                cacheRepository.delete(cached.get());
            } catch (Exception deleteEx) {
                log.warn("Manifest cache cleanup failed artifactSha256={}: {}",
                        artifactSha256, deleteEx.getMessage());
            }
            return Optional.empty();
        }
    }

    public Map<String, String> getOrBuild(AuditTask task,
                                          Path artifactPath,
                                          List<String> blackList) throws IOException {
        Optional<Map<String, String>> cached = loadCached(task, blackList);
        if (cached.isPresent()) {
            return cached.get();
        }
        long startedAt = System.nanoTime();
        boolean success = false;
        try {
            Map<String, String> manifest = artifactManifestService.buildManifest(
                    artifactPath,
                    blackList != null ? blackList : Collections.<String>emptyList());
            success = true;
            persist(task, blackList, manifest);
            return manifest;
        } finally {
            runtimeMetrics.recordManifestBuild(System.nanoTime() - startedAt, success);
        }
    }

    private void persist(AuditTask task, List<String> blackList, Map<String, String> manifest) {
        String artifactSha256 = artifactSha256(task);
        if (artifactSha256 == null || manifest == null) {
            return;
        }
        String profileKey = artifactManifestService.cacheProfileKey(blackList);
        try {
            ArtifactManifestCache row = cacheRepository
                    .findByArtifactSha256AndProfileKey(artifactSha256, profileKey)
                    .orElseGet(ArtifactManifestCache::new);
            LocalDateTime now = LocalDateTime.now();
            row.setArtifactSha256(artifactSha256);
            row.setProfileKey(profileKey);
            row.setManifestPayload(encode(manifest));
            row.setEntryCount(manifest.size());
            if (row.getCreatedAt() == null) {
                row.setCreatedAt(now);
            }
            row.setUpdatedAt(now);
            cacheRepository.save(row);
            runtimeMetrics.recordManifestPersisted();
            log.info("Manifest cache stored taskId={} artifactSha256={} entries={}",
                    task.getId(), artifactSha256, manifest.size());
        } catch (DataIntegrityViolationException race) {
            log.debug("Manifest cache already stored by concurrent task artifactSha256={}", artifactSha256);
        } catch (Exception ex) {
            runtimeMetrics.recordManifestPersistFailure();
            log.warn("Manifest cache persist failed artifactSha256={}: {}", artifactSha256, ex.getMessage());
        }
    }

    private byte[] encode(Map<String, String> manifest) throws IOException {
        byte[] json = objectMapper.writeValueAsBytes(new TreeMap<String, String>(manifest));
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(output)) {
            gzip.write(json);
        }
        return output.toByteArray();
    }

    private Map<String, String> decode(byte[] payload) throws IOException {
        if (payload == null || payload.length == 0) {
            throw new IOException("empty manifest payload");
        }
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (GZIPInputStream gzip = new GZIPInputStream(new ByteArrayInputStream(payload))) {
            byte[] buffer = new byte[8192];
            int total = 0;
            int read;
            while ((read = gzip.read(buffer)) != -1) {
                total += read;
                if (total > MAX_DECOMPRESSED_BYTES) {
                    throw new IOException("manifest payload exceeds decompression limit");
                }
                output.write(buffer, 0, read);
            }
        }
        Map<String, String> decoded = objectMapper.readValue(
                output.toByteArray(),
                new TypeReference<Map<String, String>>() {
                });
        if (decoded == null) {
            throw new IOException("manifest payload is null");
        }
        Map<String, String> manifest = new TreeMap<String, String>(decoded);
        validate(manifest);
        return manifest;
    }

    private void validate(Map<String, String> manifest) throws IOException {
        for (Map.Entry<String, String> entry : manifest.entrySet()) {
            String path = entry.getKey();
            String hash = entry.getValue();
            if (!StringUtils.hasText(path)
                    || !ArtifactPathNormalizer.normalize(path).equals(path)
                    || !StringUtils.hasText(hash)
                    || !SHA256_PATTERN.matcher(hash).matches()) {
                throw new IOException("invalid manifest entry");
            }
        }
    }

    private String artifactSha256(AuditTask task) {
        if (task == null || !StringUtils.hasText(task.getArtifactSha256())) {
            return null;
        }
        String value = task.getArtifactSha256().trim().toLowerCase();
        return SHA256_PATTERN.matcher(value).matches() ? value : null;
    }
}
