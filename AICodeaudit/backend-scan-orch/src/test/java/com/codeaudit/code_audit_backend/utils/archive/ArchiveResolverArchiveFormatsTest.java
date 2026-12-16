package com.codeaudit.code_audit_backend.utils.archive;

import org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry;
import org.apache.commons.compress.archivers.sevenz.SevenZMethod;
import org.apache.commons.compress.archivers.sevenz.SevenZOutputFile;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;
import org.apache.commons.compress.compressors.xz.XZCompressorOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * tar 系 / 7z 接入支持的行为测试：resolveForRead 归一化、上传归一化入口、
 * 解压限额（zip bomb / 条目数）与条目路径安全。
 */
class ArchiveResolverArchiveFormatsTest {

    @Test
    void resolveForReadConvertsTarFamilyToZip(@TempDir Path tmp) throws Exception {
        Map<String, byte[]> entries = sampleEntries();
        assertRoundTrip(tmp, "src.tar", buildTar(tmp, "src.tar", entries, null), entries);
        assertRoundTrip(tmp, "src.tar.gz", buildTar(tmp, "src.tar.gz", entries,
                new GzipCompressorOutputStreamFactory()), entries);
        assertRoundTrip(tmp, "src.tgz", buildTar(tmp, "src.tgz", entries,
                new GzipCompressorOutputStreamFactory()), entries);
        assertRoundTrip(tmp, "src.tar.bz2", buildTar(tmp, "src.tar.bz2", entries,
                new BZip2CompressorOutputStreamFactory()), entries);
        assertRoundTrip(tmp, "src.tar.xz", buildTar(tmp, "src.tar.xz", entries,
                new XZCompressorOutputStreamFactory()), entries);
    }

    @Test
    void resolveForReadConvertsSevenZToZip(@TempDir Path tmp) throws Exception {
        Map<String, byte[]> entries = sampleEntries();
        Path sevenZ = buildSevenZ(tmp, "src.7z", entries);
        assertRoundTrip(tmp, "src.7z", sevenZ, entries);
    }

    @Test
    void normalizeToZipStreamsConvertedArchive(@TempDir Path tmp) throws Exception {
        Map<String, byte[]> entries = sampleEntries();
        Path source = buildTar(tmp, "pkg.tar.gz", entries, new GzipCompressorOutputStreamFactory());
        Path target = tmp.resolve("normalized.zip");
        ArchiveResolver.normalizeArchiveToZip(source,
                java.nio.file.Files.newOutputStream(target), 64L * 1024L * 1024L, 1000);
        Map<String, byte[]> converted = readZipEntries(target);
        assertEquals(new TreeMap<>(entries).keySet(), new TreeMap<>(converted).keySet());
        for (Map.Entry<String, byte[]> e : entries.entrySet()) {
            assertTrue(java.util.Arrays.equals(e.getValue(), converted.get(e.getKey())));
        }
        // zip 容器无需归一化，入口直接拒绝（调用方只应对非 zip 容器调用）
        Path plainZip = tmp.resolve("plain.zip");
        writePlainZip(plainZip, entries);
        assertThrows(IOException.class, () -> ArchiveResolver.normalizeArchiveToZip(plainZip,
                java.nio.file.Files.newOutputStream(tmp.resolve("x.zip")),
                64L * 1024L * 1024L, 1000));
    }

    @Test
    void resolveForReadRejectsEntryOverSizeLimit(@TempDir Path tmp) throws Exception {
        // 40MB 高压缩比条目（gzip 后几十 KB）：超过 resolveForRead 单条目 32MB 限额，
        // 打开（即解压）阶段直接失败，不给 zip bomb 留任何落地机会
        Map<String, byte[]> bomb = new LinkedHashMap<>();
        bomb.put("big.bin", new byte[40 * 1024 * 1024]);
        Path bombTarGz = buildTar(tmp, "bomb.tar.gz", bomb, new GzipCompressorOutputStreamFactory());
        IOException error = assertThrows(IOException.class,
                () -> ArchiveResolver.resolveForRead(bombTarGz));
        assertTrue(error.getMessage().contains("exceeds configured limit"),
                "unexpected message: " + error.getMessage());
    }

    @Test
    void normalizeToZipRejectsTooManyEntries(@TempDir Path tmp) throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        for (int i = 0; i < 3; i++) {
            entries.put("f" + i + ".txt", ("v" + i).getBytes(StandardCharsets.UTF_8));
        }
        Path source = buildTar(tmp, "many.tar", entries, null);
        Path target = tmp.resolve("out.zip");
        IOException error = assertThrows(IOException.class, () ->
                ArchiveResolver.normalizeArchiveToZip(source,
                        java.nio.file.Files.newOutputStream(target), 1024L * 1024L, 2));
        assertTrue(error.getMessage().contains("too many entries"));
    }

    @Test
    void tarTraversalEntriesAreDroppedNotEscaping(@TempDir Path tmp) throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("../evil.txt", "pwn".getBytes(StandardCharsets.UTF_8));
        entries.put("ok.txt", "fine".getBytes(StandardCharsets.UTF_8));
        Path source = buildTar(tmp, "trav.tar", entries, null);
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(source)) {
            Map<String, byte[]> converted = readZipEntries(handle.getEffectivePath());
            assertFalse(converted.containsKey("../evil.txt"));
            assertTrue(converted.containsKey("ok.txt"));
        }
        assertFalse(Files.exists(tmp.resolve("evil.txt")));
    }

    // ── fixtures ──────────────────────────────────────────────────────────

    private static Map<String, byte[]> sampleEntries() {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("src/Main.java", "class Main {}".getBytes(StandardCharsets.UTF_8));
        entries.put("src/util/Helper.java", "package util;".getBytes(StandardCharsets.UTF_8));
        entries.put("config/app.yml", "name: demo".getBytes(StandardCharsets.UTF_8));
        return entries;
    }

    private interface CompressorFactory {
        OutputStream wrap(OutputStream raw) throws IOException;
    }

    private static final class GzipCompressorOutputStreamFactory implements CompressorFactory {
        @Override
        public OutputStream wrap(OutputStream raw) throws IOException {
            return new GzipCompressorOutputStream(raw);
        }
    }

    private static final class BZip2CompressorOutputStreamFactory implements CompressorFactory {
        @Override
        public OutputStream wrap(OutputStream raw) throws IOException {
            return new BZip2CompressorOutputStream(raw);
        }
    }

    private static final class XZCompressorOutputStreamFactory implements CompressorFactory {
        @Override
        public OutputStream wrap(OutputStream raw) throws IOException {
            return new XZCompressorOutputStream(raw);
        }
    }

    private static Path buildTar(Path tmp, String name, Map<String, byte[]> entries,
                                 CompressorFactory compressor) throws IOException {
        Path out = tmp.resolve(name);
        OutputStream raw = java.nio.file.Files.newOutputStream(out);
        OutputStream wrapped = compressor != null ? compressor.wrap(raw) : raw;
        try (TarArchiveOutputStream tar = new TarArchiveOutputStream(wrapped)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                TarArchiveEntry entry = new TarArchiveEntry(e.getKey());
                entry.setSize(e.getValue().length);
                tar.putArchiveEntry(entry);
                tar.write(e.getValue());
                tar.closeArchiveEntry();
            }
        }
        return out;
    }

    private static Path buildSevenZ(Path tmp, String name, Map<String, byte[]> entries)
            throws IOException {
        Path out = tmp.resolve(name);
        try (SevenZOutputFile sevenZ = new SevenZOutputFile(out.toFile())) {
            // COPY 内容编码避免测试链对 XZ for Java 写侧的额外要求
            sevenZ.setContentCompression(SevenZMethod.COPY);
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                SevenZArchiveEntry entry = new SevenZArchiveEntry();
                entry.setName(e.getKey());
                entry.setSize(e.getValue().length);
                sevenZ.putArchiveEntry(entry);
                sevenZ.write(e.getValue());
                sevenZ.closeArchiveEntry();
            }
        }
        return out;
    }

    private static void writePlainZip(Path out, Map<String, byte[]> entries) throws IOException {
        try (java.util.zip.ZipOutputStream zos =
                     new java.util.zip.ZipOutputStream(java.nio.file.Files.newOutputStream(out))) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                zos.putNextEntry(new java.util.zip.ZipEntry(e.getKey()));
                zos.write(e.getValue());
            }
        }
    }

    private static void assertRoundTrip(Path tmp, String name, Path source,
                                        Map<String, byte[]> expected) throws Exception {
        Map<String, byte[]> actual = readZipThroughResolver(source);
        assertEquals(new TreeMap<>(expected).keySet(), new TreeMap<>(actual).keySet(),
                name + " entry mismatch");
        for (Map.Entry<String, byte[]> e : expected.entrySet()) {
            assertTrue(java.util.Arrays.equals(e.getValue(), actual.get(e.getKey())),
                    name + " content mismatch for " + e.getKey());
        }
    }

    private static Map<String, byte[]> readZipThroughResolver(Path source) throws Exception {
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(source)) {
            assertEquals(ArchiveFormat.ZIP, handle.getEffectiveFormat());
            return readZipEntries(handle.getEffectivePath());
        }
    }

    private static Map<String, byte[]> readZipEntries(Path zipPath) throws IOException {
        Map<String, byte[]> result = new TreeMap<>();
        try (ZipFile zip = new ZipFile(zipPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry entry = en.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
                try (java.io.InputStream in = zip.getInputStream(entry)) {
                    byte[] chunk = new byte[8192];
                    int read;
                    while ((read = in.read(chunk)) >= 0) {
                        buffer.write(chunk, 0, read);
                    }
                }
                result.put(entry.getName(), buffer.toByteArray());
            }
        }
        return result;
    }
}
