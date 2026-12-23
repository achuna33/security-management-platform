package com.codeaudit.code_audit_backend.agent;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

final class SecurityAgentSourceReader {

    private SecurityAgentSourceReader() {
    }

    static List<SourceFile> read(Path artifactPath,
                                 Set<String> extensions,
                                 int maxEntries,
                                 long maxFileBytes) throws IOException {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            throw new IllegalArgumentException("Agent 扫描制品不存在");
        }
        List<SourceFile> sources = new ArrayList<SourceFile>();
        if (Files.isDirectory(artifactPath)) {
            walkDirectory(artifactPath, artifactPath, extensions, maxEntries,
                    maxFileBytes, sources, new int[]{0});
            return sources;
        }
        readZip(artifactPath, extensions, maxEntries, maxFileBytes, sources);
        return sources;
    }

    private static void readZip(Path artifactPath,
                                Set<String> extensions,
                                int maxEntries,
                                long maxFileBytes,
                                List<SourceFile> sources) throws IOException {
        try (ZipFile zip = ArchiveZips.open(artifactPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            int count = 0;
            while (entries.hasMoreElements() && count < maxEntries) {
                ZipEntry entry = entries.nextElement();
                count++;
                if (entry.isDirectory() || !matchesExtension(entry.getName(), extensions)
                        || entry.getSize() > maxFileBytes) {
                    continue;
                }
                try (InputStream input = zip.getInputStream(entry)) {
                    byte[] bytes = readLimited(input, maxFileBytes);
                    addSource(sources, entry.getName(), bytes);
                }
            }
        }
    }

    private static void walkDirectory(Path root,
                                      Path directory,
                                      Set<String> extensions,
                                      int maxEntries,
                                      long maxFileBytes,
                                      List<SourceFile> sources,
                                      int[] count) throws IOException {
        if (count[0] >= maxEntries) {
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
            for (Path child : stream) {
                if (count[0]++ >= maxEntries) {
                    return;
                }
                if (Files.isDirectory(child)) {
                    walkDirectory(root, child, extensions, maxEntries,
                            maxFileBytes, sources, count);
                } else if (matchesExtension(child.getFileName().toString(), extensions)
                        && Files.size(child) <= maxFileBytes) {
                    addSource(sources, root.relativize(child).toString(), Files.readAllBytes(child));
                }
            }
        }
    }

    private static void addSource(List<SourceFile> sources, String path, byte[] bytes) {
        if (bytes == null || bytes.length == 0 || containsNullByte(bytes)) {
            return;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        String[] split = content.split("\\r?\\n", -1);
        List<String> lines = new ArrayList<String>(split.length);
        Collections.addAll(lines, split);
        sources.add(new SourceFile(normalizePath(path), lines, content));
    }

    private static byte[] readLimited(InputStream input, long maxBytes) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0;
        int read;
        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IOException("源码文件超过 Agent 大小限制");
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static boolean containsNullByte(byte[] bytes) {
        int limit = Math.min(bytes.length, 4096);
        for (int i = 0; i < limit; i++) {
            if (bytes[i] == 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesExtension(String path, Set<String> extensions) {
        String normalized = normalizePath(path).toLowerCase(Locale.ROOT);
        for (String extension : extensions) {
            if (normalized.endsWith(extension)) {
                return true;
            }
        }
        return false;
    }

    static String normalizePath(String path) {
        return path == null ? "" : path.trim().replace('\\', '/');
    }

    static final class SourceFile {
        private final String path;
        private final List<String> lines;
        private final String content;

        private SourceFile(String path, List<String> lines, String content) {
            this.path = path;
            this.lines = lines;
            this.content = content;
        }

        String getPath() {
            return path;
        }

        List<String> getLines() {
            return lines;
        }

        String getContent() {
            return content;
        }
    }
}
