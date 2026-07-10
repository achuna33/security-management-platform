package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.utils.archive.NestedArchiveEntryReader;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

@Service
@RequiredArgsConstructor
@Slf4j
public class ArtifactManifestService {

    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    public Map<String, String> buildManifest(Path artifactPath, List<String> blackList) throws IOException {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            return Collections.emptyMap();
        }
        Map<String, byte[]> entries;
        if (Files.isDirectory(artifactPath)) {
            entries = readDirectory(artifactPath, blackList);
        } else {
            int unpackDepth = callGraphRuntimeConfig.resolvedUnpackMaxDepth();
            entries = NestedArchiveEntryReader.readClassAndJavaEntries(
                    artifactPath.toFile(), unpackDepth, blackList != null ? blackList : Collections.<String>emptyList());
        }
        Map<String, String> manifest = new TreeMap<String, String>();
        for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
            String normalized = ArtifactPathNormalizer.normalize(entry.getKey());
            if (normalized.isEmpty()) {
                continue;
            }
            manifest.put(normalized, sha256Hex(entry.getValue()));
        }
        log.info("制品清单构建完成 path={} entries={}", artifactPath, manifest.size());
        return manifest;
    }

    private Map<String, byte[]> readDirectory(Path root, List<String> blackList) throws IOException {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        Files.walk(root).filter(Files::isRegularFile).forEach(path -> {
            try {
                String relative = root.relativize(path).toString().replace('\\', '/');
                if (isBlacklisted(relative, blackList)) {
                    return;
                }
                if (!relative.endsWith(".java") && !relative.endsWith(".class")
                        && !ArtifactPathNormalizer.isDependencyManifest(relative)) {
                    return;
                }
                result.put(relative, Files.readAllBytes(path));
            } catch (IOException e) {
                log.warn("读取目录条目失败 {}: {}", path, e.getMessage());
            }
        });
        return result;
    }

    private boolean isBlacklisted(String path, List<String> blackList) {
        if (blackList == null) {
            return false;
        }
        for (String prefix : blackList) {
            if (path.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(bytes);
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }
}
