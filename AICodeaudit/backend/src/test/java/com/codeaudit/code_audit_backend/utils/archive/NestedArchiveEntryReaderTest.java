package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NestedArchiveEntryReaderTest {

    @TempDir
    Path tempDir;

    @Test
    void depthOne_skipsNestedJarClasses() throws Exception {
        Path fatJar = writeSpringBootLikeJar("com/example/App.class", "com/example/Dep.class");
        Map<String, byte[]> entries = NestedArchiveEntryReader.readClassAndJavaEntries(
                fatJar.toFile(), 1, Collections.<String>emptyList());

        assertTrue(entries.containsKey("BOOT-INF/classes/com/example/App.class"));
        assertFalse(entries.containsKey("BOOT-INF/lib/dep-1.0.jar!com/example/Dep.class"));
        assertEquals(1, entries.size());
    }

    @Test
    void depthTwo_includesNestedJarClasses() throws Exception {
        Path fatJar = writeSpringBootLikeJar("com/example/App.class", "com/example/Dep.class");
        Map<String, byte[]> entries = NestedArchiveEntryReader.readClassAndJavaEntries(
                fatJar.toFile(), 2, Collections.<String>emptyList());

        assertTrue(entries.containsKey("BOOT-INF/classes/com/example/App.class"));
        assertTrue(entries.containsKey("BOOT-INF/lib/dep-1.0.jar!com/example/Dep.class"));
        assertEquals(2, entries.size());
    }

    @Test
    void respectsBlacklistOnNestedPath() throws Exception {
        Path fatJar = writeSpringBootLikeJar("com/example/App.class", "com/example/Dep.class");
        Map<String, byte[]> entries = NestedArchiveEntryReader.readClassAndJavaEntries(
                fatJar.toFile(), 2, Collections.singletonList("BOOT-INF/lib/"));

        assertTrue(entries.containsKey("BOOT-INF/classes/com/example/App.class"));
        assertFalse(entries.containsKey("BOOT-INF/lib/dep-1.0.jar!com/example/Dep.class"));
        assertEquals(1, entries.size());
    }

    @Test
    void respectsBlacklistDirectoryNameInsideArchive() throws Exception {
        Path zip = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            putZipEntry(zos, "__MACOSX/._App.class", minimalClassBytes());
            putZipEntry(zos, "WEB-INF/classes/com/example/App.class", minimalClassBytes());
        }

        Map<String, byte[]> entries = NestedArchiveEntryReader.readClassAndJavaEntries(
                zip.toFile(), 1, Collections.singletonList("__MACOSX/"));

        assertFalse(entries.containsKey("__MACOSX/._App.class"));
        assertTrue(entries.containsKey("WEB-INF/classes/com/example/App.class"));
        assertEquals(1, entries.size());
    }

    private Path writeSpringBootLikeJar(String appClassPath, String depClassPath) throws Exception {
        byte[] depJar = writeSingleClassJar(depClassPath);
        Path fatJar = tempDir.resolve("app.jar");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(fatJar))) {
            putZipEntry(zos, "BOOT-INF/classes/" + appClassPath, minimalClassBytes());
            putZipEntry(zos, "BOOT-INF/lib/dep-1.0.jar", depJar);
        }
        return fatJar;
    }

    private byte[] writeSingleClassJar(String classPath) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            putZipEntry(zos, classPath, minimalClassBytes());
        }
        return baos.toByteArray();
    }

    private static void putZipEntry(ZipOutputStream zos, String name, byte[] content) throws Exception {
        ZipEntry entry = new ZipEntry(name);
        zos.putNextEntry(entry);
        zos.write(content);
        zos.closeEntry();
    }

    /** 最小合法 class 魔数 + 版本头，供条目存在性测试 */
    private static byte[] minimalClassBytes() {
        return new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 34};
    }
}
