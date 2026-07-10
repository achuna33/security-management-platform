package com.codeaudit.code_audit_backend.utils.archive;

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

/**
 * 按可配置层数递归读取 ZIP/JAR/WAR 中的 {@code .class} / {@code .java} 条目。
 * 嵌套路径使用 {@code outer.jar!inner.jar!com/example/Foo.class} 格式。
 */
public final class NestedArchiveEntryReader {

    private NestedArchiveEntryReader() {
    }

    public static Map<String, byte[]> readClassAndJavaEntries(
            File archiveFile,
            int maxUnpackDepth,
            List<String> blacklistPrefixes) throws IOException {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        int depth = Math.max(1, maxUnpackDepth);
        try (InputStream in = new FileInputStream(archiveFile)) {
            collectEntries(in, "", 1, depth, blacklistPrefixes, result);
        }
        return result;
    }

    private static void collectEntries(
            InputStream inputStream,
            String pathPrefix,
            int currentDepth,
            int maxDepth,
            List<String> blacklistPrefixes,
            Map<String, byte[]> result) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(inputStream)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().replace('\\', '/');
                if (entry.isDirectory() || !StringUtils.hasText(name)) {
                    zis.closeEntry();
                    continue;
                }

                String fullPath = pathPrefix.isEmpty() ? name : pathPrefix + name;
                if (isBlacklisted(fullPath, blacklistPrefixes)) {
                    zis.closeEntry();
                    continue;
                }

                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.endsWith(".class") || lower.endsWith(".java")) {
                    result.put(fullPath, readEntryBytes(zis));
                } else if ((lower.endsWith(".jar") || lower.endsWith(".war")) && currentDepth < maxDepth) {
                    byte[] nestedBytes = readEntryBytes(zis);
                    if (nestedBytes.length > 0) {
                        collectEntries(
                                new ByteArrayInputStream(nestedBytes),
                                fullPath + "!",
                                currentDepth + 1,
                                maxDepth,
                                blacklistPrefixes,
                                result);
                    }
                }
                zis.closeEntry();
            }
        }
    }

    private static boolean isBlacklisted(String fullPath, List<String> blacklistPrefixes) {
        if (blacklistPrefixes == null || blacklistPrefixes.isEmpty()) {
            return false;
        }
        for (String prefix : blacklistPrefixes) {
            if (prefix != null && fullPath.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static byte[] readEntryBytes(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }
}
