package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArchiveJarsTest {

    private static final Charset GBK = Charset.forName("GBK");

    @TempDir
    Path tempDir;

    @Test
    void plainArchiveIsStillOpenedAsJarFile() throws IOException {
        // 今天打得开的包行为不变：拿到的仍是 JarFile（含多版本 jar 按运行时版本取条目的语义）
        Path file = write(new RawZipBuilder()
                .utf8("com/example/A.class", new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE})
                .utf8("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n".getBytes(StandardCharsets.US_ASCII))
                .build());

        try (ZipFile open = ArchiveJars.open(file)) {
            assertTrue(open instanceof JarFile, "expected a JarFile for a plain archive, got " + open.getClass());
            assertEquals(2, open.size());
            assertEquals("Manifest-Version: 1.0\r\n", text(open, open.getEntry("META-INF/MANIFEST.MF")));
        }
    }

    @Test
    void archiveWithGbkNamesIsOpenedLeniently() throws IOException {
        // 回归现场：中文 Windows 压缩工具写出的 GBK 文件名。JDK 17+ 的 new JarFile 打开即失败，
        // JDK 8 的能打开但遍历条目时抛 MALFORMED、按名字查不到——两种都得由这里兜住
        Path file = write(new RawZipBuilder()
                .legacy("审核.txt".getBytes(GBK), "review".getBytes(StandardCharsets.US_ASCII))
                .legacy("src/主类.java".getBytes(GBK), "class A {}".getBytes(StandardCharsets.UTF_8))
                .build());
        assertFalse(strictJarFileCanReadNames(file), "the fixture should reproduce the unreadable-name case");

        List<String> names = new ArrayList<>();
        try (ZipFile open = ArchiveJars.open(file.toFile())) {
            Enumeration<? extends ZipEntry> entries = open.entries();
            while (entries.hasMoreElements()) {
                names.add(entries.nextElement().getName());
            }
            assertEquals("review", text(open, open.getEntry("审核.txt")));
            assertEquals("class A {}", text(open, open.getEntry("src/主类.java")));
            assertNull(open.getEntry("不存在的.txt"));
        }
        assertEquals("审核.txt", names.get(0));
        assertEquals("src/主类.java", names.get(1));
    }

    @Test
    void missingFileFails() {
        assertThrows(IOException.class, () -> ArchiveJars.open(tempDir.resolve("missing.zip")));
    }

    private static boolean strictJarFileCanReadNames(Path file) {
        try (JarFile strict = new JarFile(file.toString())) {
            Enumeration<JarEntry> entries = strict.entries();
            while (entries.hasMoreElements()) {
                entries.nextElement();
            }
            return strict.getJarEntry("审核.txt") != null;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    private Path write(byte[] zip) throws IOException {
        Path file = tempDir.resolve("artifact-" + System.nanoTime() + ".zip");
        Files.write(file, zip);
        return file;
    }

    private static String text(ZipFile zip, ZipEntry entry) throws IOException {
        assertNotNull(entry);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = zip.getInputStream(entry)) {
            byte[] buffer = new byte[256];
            for (int n; (n = in.read(buffer)) != -1; ) {
                out.write(buffer, 0, n);
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
