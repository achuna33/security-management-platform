package com.codeaudit.code_audit_backend.utils.archive;

import com.codeaudit.code_audit_backend.scan.StreamingFileCallback;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

/**
 * 按可配置层数递归读取 ZIP/JAR/WAR 中的 {@code .class} / {@code .java} 条目。
 * 嵌套路径使用 {@code outer.jar!inner.jar!com/example/Foo.class} 格式。
 *
 * <p>条目名按 {@link ZipEntryCharsets} 的口径解码：中文 Windows 压缩工具写出的 GBK 文件名
 * 不会让读取在这里中止。
 */
public final class NestedArchiveEntryReader {

    static final int MAX_ENTRY_BYTES = 256 * 1024 * 1024;
    // 总量上限是流式工作量闸（防 zip 炸弹拖垮 CPU/时间），内存由单 entry 上限约束；
    // 依赖入包后制品常态 300MB+（解压后 class 总量更高），256MB 会误杀合法包
    static final long MAX_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;

    private NestedArchiveEntryReader() {
    }

    public static Map<String, byte[]> readClassAndJavaEntries(
            File archiveFile,
            int maxUnpackDepth,
            List<String> blacklistPrefixes) throws IOException {
        return readClassAndJavaEntries(
                archiveFile, maxUnpackDepth, blacklistPrefixes, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
    }

    static Map<String, byte[]> readClassAndJavaEntries(
            File archiveFile,
            int maxUnpackDepth,
            List<String> blacklistPrefixes,
            int maxEntryBytes) throws IOException {
        return readClassAndJavaEntries(
                archiveFile, maxUnpackDepth, blacklistPrefixes, maxEntryBytes, MAX_TOTAL_BYTES);
    }

    static Map<String, byte[]> readClassAndJavaEntries(
            File archiveFile,
            int maxUnpackDepth,
            List<String> blacklistPrefixes,
            int maxEntryBytes,
            long maxTotalBytes) throws IOException {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        int depth = Math.max(1, maxUnpackDepth);
        ReadBudget budget = new ReadBudget(normalizeMaxTotalBytes(maxTotalBytes));
        try (InputStream in = new FileInputStream(archiveFile)) {
            collectEntries(
                    in, "", 1, depth, blacklistPrefixes, result, false,
                    normalizeMaxEntryBytes(maxEntryBytes), budget);
        }
        return result;
    }

    public static Map<String, byte[]> readClassJavaAndDependencyManifestEntries(
            File archiveFile,
            int maxUnpackDepth,
            List<String> blacklistPrefixes) throws IOException {
        return readClassJavaAndDependencyManifestEntries(
                archiveFile, maxUnpackDepth, blacklistPrefixes, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
    }

    static Map<String, byte[]> readClassJavaAndDependencyManifestEntries(
            File archiveFile,
            int maxUnpackDepth,
            List<String> blacklistPrefixes,
            int maxEntryBytes) throws IOException {
        return readClassJavaAndDependencyManifestEntries(
                archiveFile, maxUnpackDepth, blacklistPrefixes, maxEntryBytes, MAX_TOTAL_BYTES);
    }

    static Map<String, byte[]> readClassJavaAndDependencyManifestEntries(
            File archiveFile,
            int maxUnpackDepth,
            List<String> blacklistPrefixes,
            int maxEntryBytes,
            long maxTotalBytes) throws IOException {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        int depth = Math.max(1, maxUnpackDepth);
        ReadBudget budget = new ReadBudget(normalizeMaxTotalBytes(maxTotalBytes));
        try (InputStream in = new FileInputStream(archiveFile)) {
            collectEntries(
                    in, "", 1, depth, blacklistPrefixes, result, true,
                    normalizeMaxEntryBytes(maxEntryBytes), budget);
        }
        return result;
    }

    private static void collectEntries(
            InputStream inputStream,
            String pathPrefix,
            int currentDepth,
            int maxDepth,
            List<String> blacklistPrefixes,
            Map<String, byte[]> result,
            boolean includeDependencyManifests,
            int maxEntryBytes,
            ReadBudget budget) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(inputStream, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().replace('\\', '/');
                if (entry.isDirectory() || !StringUtils.hasText(name)) {
                    zis.closeEntry();
                    continue;
                }

                String fullPath = pathPrefix.isEmpty() ? name : pathPrefix + name;
                if (ArchiveBlacklistMatcher.matches(fullPath, blacklistPrefixes)) {
                    zis.closeEntry();
                    continue;
                }

                String lower = name.toLowerCase(Locale.ROOT);
                // 源码清单覆盖 PHP/Go（TODO-021 实机联调暴露：.php/.go 不入清单 →
                // 内容变化对 scope 指纹不可见，增量误判 IDENTICAL 复用旧结果）
                if (lower.endsWith(".class") || lower.endsWith(".java")
                        || lower.endsWith(".php") || lower.endsWith(".go")
                        || (includeDependencyManifests
                        && (ArtifactPathNormalizer.isDependencyManifest(fullPath)
                        || ArtifactPathNormalizer.isCallGraphSemanticConfig(fullPath)))) {
                    result.put(fullPath, readEntryBytes(zis, maxEntryBytes, budget));
                } else if ((lower.endsWith(".jar") || lower.endsWith(".war")) && currentDepth < maxDepth) {
                    byte[] nestedBytes = readEntryBytes(zis, maxEntryBytes, budget);
                    if (nestedBytes.length > 0) {
                        collectEntries(
                                new ByteArrayInputStream(nestedBytes),
                                fullPath + "!",
                                currentDepth + 1,
                                maxDepth,
                                blacklistPrefixes,
                                result,
                                includeDependencyManifests,
                                maxEntryBytes,
                                budget);
                    }
                }
                zis.closeEntry();
            }
        }
    }

    static byte[] readEntryBytes(InputStream in, int maxEntryBytes) throws IOException {
        return readEntryBytes(in, maxEntryBytes, new ReadBudget(MAX_TOTAL_BYTES));
    }

    private static byte[] readEntryBytes(InputStream in,
                                         int maxEntryBytes,
                                         ReadBudget budget) throws IOException {
        int limit = normalizeMaxEntryBytes(maxEntryBytes);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(chunk)) != -1) {
            total += read;
            if (total > limit) {
                throw new IOException("archive entry exceeds max size: " + limit);
            }
            budget.reserve(read);
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private static int normalizeMaxEntryBytes(int maxEntryBytes) {
        return Math.max(1, maxEntryBytes);
    }

    private static long normalizeMaxTotalBytes(long maxTotalBytes) {
        return Math.max(1L, maxTotalBytes);
    }

    private static final class ReadBudget {
        private final long maxBytes;
        private long consumedBytes;

        private ReadBudget(long maxBytes) {
            this.maxBytes = maxBytes;
        }

        private void reserve(int bytes) throws IOException {
            consumedBytes += bytes;
            if (consumedBytes > maxBytes) {
                throw new IOException("archive entries exceed total max size: " + maxBytes);
            }
        }
    }

    /**
     * 流式处理制品文件（内存优化阶段 2）：每个 entry 即解即用，不累积到 Map。
     *
     * @param artifactFile    待解压的制品文件
     * @param callback        每个文件 entry 的处理回调
     * @param maxDepth        最大嵌套层数（1 = 仅顶层，2 = 一层嵌套 JAR）
     * @param maxEntryBytes   单个 entry 最大字节数
     * @param maxTotalBytes   所有 entry 累计最大字节数
     * @throws IOException    解压或回调处理失败
     */
    public static void processEntriesStreaming(File artifactFile,
                                               StreamingFileCallback callback,
                                               int maxDepth,
                                               int maxEntryBytes,
                                               long maxTotalBytes) throws IOException {
        if (artifactFile == null || callback == null) {
            throw new IllegalArgumentException("artifactFile and callback must not be null");
        }
        if (maxDepth < 1) {
            throw new IllegalArgumentException("maxDepth must be >= 1");
        }
        ReadBudget budget = new ReadBudget(normalizeMaxTotalBytes(maxTotalBytes));
        try (FileInputStream fis = new FileInputStream(artifactFile)) {
            String rootName = artifactFile.getName();
            processZipStreaming(fis, rootName, "", callback, 1, maxDepth, maxEntryBytes, budget);
            callback.onComplete();
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            // 这里既可能是回调处理失败，也可能是读压缩包失败（条目损坏、不支持的方法…）。
            // 文案带上根因：以前统一写成 callback processing failed，真实原因只在后端日志的堆栈里
            throw new IOException("处理压缩包条目失败：" + rootCause(e), e);
        }
    }

    private static String rootCause(Throwable error) {
        Throwable root = error;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return root.getClass().getSimpleName() + ": " + root.getMessage();
    }

    private static void processZipStreaming(InputStream in,
                                            String archiveName,
                                            String pathPrefix,
                                            StreamingFileCallback callback,
                                            int currentDepth,
                                            int maxDepth,
                                            int maxEntryBytes,
                                            ReadBudget budget) throws Exception {
        try (ZipInputStream zis = new ZipInputStream(in, ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String entryName = entry.getName();
                if (!StringUtils.hasText(entryName)) {
                    continue;
                }
                String normalizedName = ArtifactPathNormalizer.normalize(entryName);
                String fullPath = pathPrefix.isEmpty() ? normalizedName : pathPrefix + "!" + normalizedName;

                if (isNestedArchive(normalizedName) && currentDepth < maxDepth) {
                    byte[] nestedBytes = readEntryBytes(zis, maxEntryBytes, budget);
                    try (ByteArrayInputStream bais = new ByteArrayInputStream(nestedBytes)) {
                        processZipStreaming(bais, normalizedName, fullPath, callback, currentDepth + 1, maxDepth, maxEntryBytes, budget);
                    }
                } else if (isTargetFile(normalizedName)) {
                    byte[] bytes = readEntryBytes(zis, maxEntryBytes, budget);
                    callback.onFile(fullPath, bytes);
                }
                zis.closeEntry();
            }
        }
    }

    private static boolean isTargetFile(String normalizedName) {
        String lower = normalizedName.toLowerCase(Locale.ROOT);
        return lower.endsWith(".class") || lower.endsWith(".java");
    }

    private static boolean isNestedArchive(String normalizedName) {
        String lower = normalizedName.toLowerCase(Locale.ROOT);
        return lower.endsWith(".jar") || lower.endsWith(".war");
    }
}

