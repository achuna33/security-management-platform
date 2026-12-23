package com.codeaudit.verifier.analysis;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.codeaudit.verifier.common.ZipEntryCharsets.ZIP_ENTRY_NAMES;

@Component
public class SourceReader {

    // Verify 模板按源码文本取证，与语言无关。PHP / Go 制品此前不在扩展名表里，候选一律 SOURCE_NOT_FOUND
    // （「未找到候选源码文件」）——不是模板不支持，而是源码根本没读进来。
    private static final Set<String> DEFAULT_EXTENSIONS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(
                    ".java", ".kt", ".groovy", ".js", ".jsx", ".ts", ".tsx", ".py", ".php", ".go",
                    ".yml", ".yaml", ".properties")));

    @Value("${security-agent-verifier.max-source-files:10000}")
    private int maxSourceFiles;

    @Value("${security-agent-verifier.max-source-file-bytes:2097152}")
    private long maxSourceFileBytes;

    @Value("${security-agent-verifier.max-total-source-bytes:67108864}")
    private long maxTotalSourceBytes;

    @Value("${security-agent-verifier.max-artifact-bytes:268435456}")
    private long maxArtifactBytes;

    @Value("${security-agent-verifier.allowed-artifact-roots:}")
    private String allowedArtifactRoots;

    public List<SourceFile> read(Path artifactPath) throws IOException {
        if (!isReadableArtifact(artifactPath)) {
            return Collections.emptyList();
        }
        if (Files.isDirectory(artifactPath)) {
            return readDirectory(artifactPath);
        }
        return readZip(artifactPath);
    }

    public String sha256(Path artifactPath) throws IOException {
        if (!isReadableArtifact(artifactPath) || Files.isDirectory(artifactPath)) {
            return null;
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
        try (InputStream input = Files.newInputStream(artifactPath)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) >= 0) {
                digest.update(buffer, 0, read);
            }
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte value : digest.digest()) {
            hex.append(String.format("%02x", value & 0xff));
        }
        return hex.toString();
    }

    private List<SourceFile> readDirectory(Path root) throws IOException {
        List<SourceFile> files = new ArrayList<SourceFile>();
        long[] totalBytes = new long[]{0L};
        try (Stream<Path> stream = Files.walk(root)) {
            stream.filter(Files::isRegularFile)
                    .filter(path -> hasSupportedExtension(path.toString()))
                    .forEach(path -> {
                        try {
                            long size = Files.size(path);
                            if (files.size() >= maxSourceFiles
                                    || size > maxSourceFileBytes
                                    || totalBytes[0] + size > maxTotalSourceBytes) {
                                return;
                            }
                            files.add(new SourceFile(normalize(root.relativize(path).toString()),
                                    Files.readString(path, StandardCharsets.UTF_8)));
                            totalBytes[0] += size;
                        } catch (IOException ignored) {
                            // Skip unreadable source snippets.
                        }
                    });
        }
        return files;
    }

    private List<SourceFile> readZip(Path artifactPath) throws IOException {
        List<SourceFile> files = new ArrayList<SourceFile>();
        try (InputStream input = Files.newInputStream(artifactPath);
             ZipInputStream zip = new ZipInputStream(input, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            long totalBytes = 0L;
            while ((entry = zip.getNextEntry()) != null && files.size() < maxSourceFiles) {
                if (entry.isDirectory() || !hasSupportedExtension(entry.getName())
                        || entry.getSize() > maxSourceFileBytes
                        || totalBytes >= maxTotalSourceBytes) {
                    continue;
                }
                long remaining = maxTotalSourceBytes - totalBytes;
                byte[] content = readLimited(zip, Math.min(maxSourceFileBytes, remaining));
                if (content.length == 0 && entry.getSize() != 0) {
                    continue;
                }
                files.add(new SourceFile(normalize(entry.getName()),
                        new String(content, StandardCharsets.UTF_8)));
                totalBytes += content.length;
            }
        }
        return files;
    }

    private byte[] readLimited(InputStream input, long maxBytes) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0L;
        int read;
        while ((read = input.read(buffer)) >= 0) {
            total += read;
            if (total > maxBytes) {
                break;
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private boolean hasSupportedExtension(String path) {
        if (!StringUtils.hasText(path)) {
            return false;
        }
        String lower = path.toLowerCase();
        for (String extension : DEFAULT_EXTENSIONS) {
            if (lower.endsWith(extension)) {
                return true;
            }
        }
        return false;
    }

    private boolean isAllowedArtifactPath(Path artifactPath) throws IOException {
        if (!StringUtils.hasText(allowedArtifactRoots)) {
            return true;
        }
        Path candidate = artifactPath.toRealPath();
        for (String item : allowedArtifactRoots.split(",")) {
            if (!StringUtils.hasText(item)) {
                continue;
            }
            Path configuredRoot = Paths.get(item.trim()).toAbsolutePath().normalize();
            Path root = Files.exists(configuredRoot) ? configuredRoot.toRealPath() : configuredRoot;
            if (candidate.startsWith(root)) {
                return true;
            }
        }
        return false;
    }

    private boolean isReadableArtifact(Path artifactPath) throws IOException {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            return false;
        }
        if (!isAllowedArtifactPath(artifactPath)) {
            throw new SecurityException("artifact path is outside configured roots");
        }
        return Files.isDirectory(artifactPath) || Files.size(artifactPath) <= maxArtifactBytes;
    }

    public SourceFile findByPath(List<SourceFile> sources, String path) {
        String normalized = normalize(path);
        for (SourceFile source : sources) {
            if (source.getPath().equals(normalized)
                    || source.getPath().endsWith("/" + normalized)
                    || normalized.endsWith("/" + source.getPath())) {
                return source;
            }
        }
        return null;
    }

    public static String normalize(String path) {
        return path == null ? "" : path.trim().replace('\\', '/');
    }

    public static final class SourceFile {
        private final String path;
        private final String content;
        private final List<String> lines;

        public SourceFile(String path, String content) {
            this.path = path;
            this.content = content == null ? "" : content;
            this.lines = Arrays.asList(this.content.split("\\R", -1));
        }

        public String getPath() {
            return path;
        }

        public String getContent() {
            return content;
        }

        public List<String> getLines() {
            return lines;
        }
    }
}
