package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SafeZipExtractor 解压膨胀防线：条目数上限与解压总量上限（zip bomb 拦截），
 * 以及既有 zip-slip 防护不回归。
 */
class SafeZipExtractorLimitsTest {

    @Test
    void extractsNormalZip(@TempDir Path tmp) throws Exception {
        Path zip = tmp.resolve("ok.zip");
        writeZip(zip, new String[]{"a.txt", "d/b.txt"}, 16);
        Path target = tmp.resolve("out");
        SafeZipExtractor.extract(zip, target);
        assertEquals("aaaaaaaaaaaaaaaa", new String(
                Files.readAllBytes(target.resolve("a.txt")), StandardCharsets.UTF_8));
    }

    @Test
    void rejectsWhenTotalBytesExceedLimit(@TempDir Path tmp) throws Exception {
        // 两个 64KB 条目，总量限额 64KB：第二个条目写入途中触发
        Path zip = tmp.resolve("bomb.zip");
        writeZip(zip, new String[]{"a.bin", "b.bin"}, 64 * 1024);
        IOException error = assertThrows(IOException.class, () ->
                SafeZipExtractor.extract(zip, tmp.resolve("out"), 100, 64L * 1024L));
        assertTrue(error.getMessage().contains("解压总量"), "unexpected: " + error.getMessage());
    }

    @Test
    void rejectsWhenEntryCountExceedLimit(@TempDir Path tmp) throws Exception {
        Path zip = tmp.resolve("many.zip");
        writeZip(zip, new String[]{"a.txt", "b.txt", "c.txt"}, 8);
        IOException error = assertThrows(IOException.class, () ->
                SafeZipExtractor.extract(zip, tmp.resolve("out"), 2, 1024L * 1024L));
        assertTrue(error.getMessage().contains("条目数"), "unexpected: " + error.getMessage());
    }

    @Test
    void stillBlocksZipSlip(@TempDir Path tmp) throws Exception {
        Path zip = tmp.resolve("slip.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("../evil.txt"));
            zos.write("pwn".getBytes(StandardCharsets.UTF_8));
        }
        assertThrows(IOException.class, () ->
                SafeZipExtractor.extract(zip, tmp.resolve("out")));
        assertTrue(!Files.exists(tmp.resolve("evil.txt")));
    }

    private static void writeZip(Path out, String[] names, int contentBytes) throws IOException {
        byte[] content = new byte[contentBytes];
        java.util.Arrays.fill(content, (byte) 'a');
        try (OutputStream fileOut = Files.newOutputStream(out);
             ZipOutputStream zos = new ZipOutputStream(fileOut)) {
            for (String name : names) {
                zos.putNextEntry(new ZipEntry(name));
                zos.write(content);
            }
        }
    }
}
