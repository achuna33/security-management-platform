package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveBlacklistMatcher;
import com.codeaudit.code_audit_backend.utils.archive.NestedArchiveEntryReader;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.Iterator;
import java.util.stream.Stream;

@Service
@RequiredArgsConstructor
@Slf4j
public class ArtifactManifestService {

    private static final String MANIFEST_FORMAT_VERSION = "v3";
    static final long MAX_MANIFEST_ENTRY_BYTES = 256L * 1024L * 1024L;
    // 依赖入包后制品常态 300MB+，清单总量闸同步放宽（工作量闸，内存由单 entry 上限约束）
    static final long MAX_MANIFEST_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;

    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    public String cacheProfileKey(List<String> blackList) {
        Set<String> normalized = new TreeSet<String>();
        if (blackList != null) {
            for (String entry : blackList) {
                if (entry != null && !entry.trim().isEmpty()) {
                    normalized.add(entry.trim().replace('\\', '/'));
                }
            }
        }
        StringBuilder profile = new StringBuilder(MANIFEST_FORMAT_VERSION)
                .append("|depth=")
                .append(callGraphRuntimeConfig.resolvedUnpackMaxDepth());
        for (String entry : normalized) {
            profile.append("|blacklist=").append(entry);
        }
        return sha256Hex(profile.toString().getBytes(StandardCharsets.UTF_8));
    }

    public Map<String, String> buildManifest(Path artifactPath, List<String> blackList) throws IOException {
        return buildManifest(artifactPath, blackList, MAX_MANIFEST_ENTRY_BYTES, MAX_MANIFEST_TOTAL_BYTES);
    }

    Map<String, String> buildManifest(Path artifactPath,
                                      List<String> blackList,
                                      long maxManifestEntryBytes) throws IOException {
        return buildManifest(
                artifactPath, blackList, maxManifestEntryBytes, MAX_MANIFEST_TOTAL_BYTES);
    }

    Map<String, String> buildManifest(Path artifactPath,
                                      List<String> blackList,
                                      long maxManifestEntryBytes,
                                      long maxManifestTotalBytes) throws IOException {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            return Collections.emptyMap();
        }
        long maxEntryBytes = normalizeMaxEntryBytes(maxManifestEntryBytes);
        long maxTotalBytes = normalizeMaxEntryBytes(maxManifestTotalBytes);
        Map<String, byte[]> entries;
        if (Files.isDirectory(artifactPath)) {
            entries = readDirectory(artifactPath, blackList, maxEntryBytes, maxTotalBytes);
        } else {
            int unpackDepth = callGraphRuntimeConfig.resolvedUnpackMaxDepth();
            entries = NestedArchiveEntryReader.readClassJavaAndDependencyManifestEntries(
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

    private Map<String, byte[]> readDirectory(Path root,
                                             List<String> blackList,
                                             long maxEntryBytes,
                                             long maxTotalBytes) throws IOException {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        long totalBytes = 0L;
        try (Stream<Path> paths = Files.walk(root)) {
            Iterator<Path> iterator = paths.filter(Files::isRegularFile).iterator();
            while (iterator.hasNext()) {
                Path path = iterator.next();
                String relative = root.relativize(path).toString().replace('\\', '/');
                if (ArchiveBlacklistMatcher.matches(relative, blackList)) {
                    continue;
                }
                if (!relative.endsWith(".java") && !relative.endsWith(".class")
                        && !relative.endsWith(".php") && !relative.endsWith(".go")
                        && !relative.endsWith(".js") && !relative.endsWith(".mjs")
                        && !relative.endsWith(".cjs") && !relative.endsWith(".ts")
                        && !relative.endsWith(".mts") && !relative.endsWith(".cts")
                        && !relative.endsWith(".jsx") && !relative.endsWith(".tsx")
                        && !relative.endsWith(".cs") && !relative.endsWith(".csproj")
                        && !relative.endsWith(".sln") && !relative.endsWith(".aspx")
                        && !relative.endsWith(".ascx") && !relative.endsWith(".master")
                        && !relative.endsWith(".asp") && !relative.endsWith(".config")
                        && !relative.endsWith(".c") && !relative.endsWith(".cc")
                        && !relative.endsWith(".cpp") && !relative.endsWith(".cxx")
                        && !relative.endsWith(".h") && !relative.endsWith(".hpp")
                        && !relative.endsWith(".hh") && !relative.endsWith(".hxx")
                        && !relative.endsWith("CMakeLists.txt") && !relative.endsWith("meson.build")
                        && !relative.endsWith("conanfile.txt") && !relative.endsWith("conanfile.py")
                        && !relative.endsWith("Makefile") && !relative.endsWith("Makefile.am")
                        && !relative.endsWith("configure.ac")
                        && !(relative.endsWith(".dll") && (relative.toLowerCase().contains("/bin/")
                        || relative.toLowerCase().startsWith("bin/")))
                        && !ArtifactPathNormalizer.isDependencyManifest(relative)
                        && !ArtifactPathNormalizer.isCallGraphSemanticConfig(relative)) {
                    continue;
                }
                long size = boundedSize(path, relative, maxEntryBytes);
                totalBytes += size;
                if (totalBytes > maxTotalBytes) {
                    throw new IOException("manifest entries exceed total max size: " + maxTotalBytes);
                }
                result.put(relative, Files.readAllBytes(path));
            }
        }
        return result;
    }

    private long boundedSize(Path path, String relative, long maxEntryBytes) throws IOException {
        long size = Files.size(path);
        if (size > maxEntryBytes) {
            throw new IOException("manifest entry exceeds max size: " + relative);
        }
        return size;
    }

    private long normalizeMaxEntryBytes(long maxManifestEntryBytes) {
        return Math.max(1L, maxManifestEntryBytes);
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
