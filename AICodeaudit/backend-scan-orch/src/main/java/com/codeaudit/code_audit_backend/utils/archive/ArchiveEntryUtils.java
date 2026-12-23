package com.codeaudit.code_audit_backend.utils.archive;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.Objects;

public final class ArchiveEntryUtils {
    private static final long DEFAULT_MAX_ENTRY_BYTES = 32L * 1024L * 1024L;

    private ArchiveEntryUtils() {
    }

    /**
     * 统一 ZIP/JAR 内路径：反斜杠转正斜杠、去首尾空白、去前导 ./ 与 /。
     */
    public static String normalizeEntryPath(String path) {
        if (path == null) {
            return "";
        }
        String n = path.replace('\\', '/').trim();
        while (n.startsWith("./")) {
            n = n.substring(2);
        }
        while (n.startsWith("/")) {
            n = n.substring(1);
        }
        return n;
    }

    public static ZipEntry findZipEntry(ZipFile zipFile, String path) {
        String normalizedPath = normalizeEntryPath(path);
        if (zipFile == null || normalizedPath.isEmpty() || containsTraversal(normalizedPath)) {
            return null;
        }
        ZipEntry entry = zipFile.getEntry(normalizedPath);
        if (entry != null && !entry.isDirectory()) {
            return entry;
        }
        if (!path.equals(normalizedPath)) {
            entry = zipFile.getEntry(path);
            if (entry != null && !entry.isDirectory()) {
                return entry;
            }
        }
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry ze = entries.nextElement();
            if (ze.isDirectory()) {
                continue;
            }
            String name = normalizeEntryPath(ze.getName());
            if (name.equals(normalizedPath)
                    || name.endsWith("/" + normalizedPath)) {
                return ze;
            }
        }
        return null;
    }

    public static ZipEntry findJarEntry(ZipFile jarFile, String path) {
        String normalizedPath = normalizeEntryPath(path);
        if (jarFile == null || normalizedPath.isEmpty() || containsTraversal(normalizedPath)) {
            return null;
        }
        ZipEntry entry = jarFile.getEntry(normalizedPath);
        if (entry != null && !entry.isDirectory()) {
            return entry;
        }
        if (!path.equals(normalizedPath)) {
            entry = jarFile.getEntry(path);
            if (entry != null && !entry.isDirectory()) {
                return entry;
            }
        }
        Enumeration<? extends ZipEntry> entries = jarFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry je = entries.nextElement();
            if (je.isDirectory()) {
                continue;
            }
            String name = normalizeEntryPath(je.getName());
            if (name.equals(normalizedPath)
                    || name.endsWith("/" + normalizedPath)) {
                return je;
            }
        }
        return null;
    }

    public static byte[] readAllBytes(InputStream is) throws IOException {
        // Keep the legacy API source-compatible, but do not retain its former
        // unbounded allocation behavior.  Call readBounded directly when a
        // caller has a tighter or different limit.
        return readBounded(is, DEFAULT_MAX_ENTRY_BYTES);
    }

    /**
     * Read one archive entry without allowing an attacker-controlled stream to
     * allocate an unbounded byte array.  A declared ZIP size is advisory (it
     * may be -1), therefore the actual stream is always checked as it is read.
     *
     * @param is            entry stream
     * @param maxBytes      inclusive upper bound for the returned bytes
     * @param expectedBytes declared size, or a negative value when unknown
     */
    public static byte[] readBounded(InputStream is, long maxBytes, long expectedBytes) throws IOException {
        Objects.requireNonNull(is, "is");
        if (maxBytes < 0L || maxBytes > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("maxBytes must be between 0 and Integer.MAX_VALUE");
        }
        if (expectedBytes > maxBytes) {
            throw new IOException("archive entry exceeds configured read limit: " + expectedBytes);
        }
        int initial = (int) Math.min(Math.min(maxBytes, 8192L), Integer.MAX_VALUE);
        ByteArrayOutputStream baos = new ByteArrayOutputStream(initial);
        byte[] buf = new byte[8192];
        long total = 0L;
        int n;
        while ((n = is.read(buf)) != -1) {
            if (n == 0) {
                int one = is.read();
                if (one == -1) {
                    break;
                }
                if (total >= maxBytes) {
                    throw new IOException("archive entry exceeds configured read limit: " + maxBytes);
                }
                baos.write(one);
                total++;
                continue;
            }
            if (total > maxBytes - n) {
                throw new IOException("archive entry exceeds configured read limit: " + maxBytes);
            }
            baos.write(buf, 0, n);
            total += n;
        }
        if (expectedBytes >= 0L && total != expectedBytes) {
            throw new IOException("archive entry short read: expected " + expectedBytes + " bytes, got " + total);
        }
        return baos.toByteArray();
    }

    public static byte[] readBounded(InputStream is, long maxBytes) throws IOException {
        return readBounded(is, maxBytes, -1L);
    }

    private static boolean containsTraversal(String path) {
        if (path.startsWith("/") || path.startsWith("../") || path.equals("..")
                || path.contains("/../") || path.endsWith("/..")) {
            return true;
        }
        for (String segment : path.split("/")) {
            if ("..".equals(segment)) {
                return true;
            }
        }
        return false;
    }
}
