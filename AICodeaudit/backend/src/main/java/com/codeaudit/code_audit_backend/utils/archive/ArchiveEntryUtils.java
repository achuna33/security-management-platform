package com.codeaudit.code_audit_backend.utils.archive;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class ArchiveEntryUtils {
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
                    || name.endsWith(normalizedPath)
                    || normalizedPath.endsWith(name)) {
                return ze;
            }
        }
        return null;
    }

    public static JarEntry findJarEntry(JarFile jarFile, String path) {
        String normalizedPath = normalizeEntryPath(path);
        JarEntry entry = jarFile.getJarEntry(normalizedPath);
        if (entry != null && !entry.isDirectory()) {
            return entry;
        }
        if (!path.equals(normalizedPath)) {
            entry = jarFile.getJarEntry(path);
            if (entry != null && !entry.isDirectory()) {
                return entry;
            }
        }
        Enumeration<JarEntry> entries = jarFile.entries();
        while (entries.hasMoreElements()) {
            JarEntry je = entries.nextElement();
            if (je.isDirectory()) {
                continue;
            }
            String name = normalizeEntryPath(je.getName());
            if (name.equals(normalizedPath)
                    || name.endsWith(normalizedPath)
                    || normalizedPath.endsWith(name)) {
                return je;
            }
        }
        return null;
    }

    public static byte[] readAllBytes(InputStream is) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = is.read(buf)) != -1) {
            baos.write(buf, 0, n);
        }
        return baos.toByteArray();
    }
}
