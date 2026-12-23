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
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 回归现场：制品里有中文 Windows 压缩工具写出的 GBK 文件名。修改前 JDK 读取器在这里抛异常，整个扫描中止。
 *
 * <p>JDK 13 起四种形态都按宽容字符集读、名字逐条正确。JDK 12 及更早的版本按名字取条目时要把名字转回字节，
 * 纯 GBK 的包走真实 GB18030 的退路，混了 UTF-8 名字的包明确报错——不会带着取不到的条目往下走。
 */
class ArchiveZipsTest {

    private static final Charset GBK = Charset.forName("GBK");

    @TempDir
    Path tempDir;

    @Test
    void plainUtf8ArchiveIsReadAsIs() throws IOException {
        Path file = write(plainUtf8());

        try (ZipFile viaPath = ArchiveZips.open(file);
             ZipFile viaFile = ArchiveZips.open(file.toFile());
             ZipFile viaString = ArchiveZips.open(file.toString())) {
            for (ZipFile zip : new ZipFile[] {viaPath, viaFile, viaString}) {
                assertEquals(names("src/App.java", "流程/带标志位.txt"), entryNames(zip));
                assertEquals("flagged utf8", text(zip, zip.getEntry("流程/带标志位.txt")));
            }
        }
    }

    @Test
    void homogeneousGbkArchiveIsReadWithCorrectNamesOnEveryJdk() throws IOException {
        Path file = write(homogeneousGbk());

        try (ZipFile zip = ArchiveZips.open(file)) {
            assertEquals(names("src/App.java", "审核.txt", "src/主类.java"), entryNames(zip));
            assertEquals("review", text(zip, zip.getEntry("审核.txt")));
            assertEquals("class A {}", text(zip, zip.getEntry("src/主类.java")));
            assertNull(zip.getEntry("不存在的.txt"));
        }
    }

    @Test
    void archiveMixingGbkAndFlaggedUtf8Names() throws IOException {
        assertMixedEncodingBehaviour(new RawZipBuilder()
                .legacy("审核.txt".getBytes(GBK), "review".getBytes(StandardCharsets.UTF_8))
                .utf8("流程/带标志位.txt", "flagged utf8".getBytes(StandardCharsets.UTF_8))
                .build(), "审核.txt", "review", "流程/带标志位.txt", "flagged utf8");
    }

    @Test
    void archiveMixingGbkAndUnflaggedUtf8Names() throws IOException {
        assertMixedEncodingBehaviour(new RawZipBuilder()
                .legacy("审核.txt".getBytes(GBK), "review".getBytes(StandardCharsets.UTF_8))
                // 不带标志位的 UTF-8 名字：按 GB18030 解会变成乱码，不能被悄悄接受
                .entry("流程.txt".getBytes(StandardCharsets.UTF_8), 0x0002, new byte[0], new byte[0],
                        "plain utf8".getBytes(StandardCharsets.UTF_8))
                .build(), "审核.txt", "review", "流程.txt", "plain utf8");
    }

    @Test
    void missingFileFails() {
        assertThrows(IOException.class, () -> ArchiveZips.open(tempDir.resolve("missing.zip")));
    }

    private void assertMixedEncodingBehaviour(byte[] zipBytes, String gbkName, String gbkContent,
                                              String utf8Name, String utf8Content) throws IOException {
        Path file = write(zipBytes);
        if (JdkZipLookupSupport.byDecodedName()) {
            try (ZipFile zip = ArchiveZips.open(file)) {
                assertEquals(names(gbkName, utf8Name), entryNames(zip));
                assertEquals(gbkContent, text(zip, zip.getEntry(gbkName)));
                assertEquals(utf8Content, text(zip, zip.getEntry(utf8Name)));
            }
            return;
        }
        ZipException error = assertThrows(ZipException.class, () -> ArchiveZips.open(file));
        assertTrue(error.getMessage().contains("Java 17"), error.getMessage());
        assertTrue(error.getMessage().contains(file.getFileName().toString()), error.getMessage());
    }

    private static byte[] plainUtf8() throws IOException {
        return new RawZipBuilder()
                .utf8("src/App.java", "class App {}".getBytes(StandardCharsets.UTF_8))
                .utf8("流程/带标志位.txt", "flagged utf8".getBytes(StandardCharsets.UTF_8))
                .build();
    }

    private static byte[] homogeneousGbk() throws IOException {
        return new RawZipBuilder()
                .utf8("src/App.java", "class App {}".getBytes(StandardCharsets.UTF_8))
                .legacy("审核.txt".getBytes(GBK), "review".getBytes(StandardCharsets.UTF_8))
                .legacy("src/主类.java".getBytes(GBK), "class A {}".getBytes(StandardCharsets.UTF_8))
                .build();
    }

    private Path write(byte[] zip) throws IOException {
        Path file = tempDir.resolve("artifact-" + System.nanoTime() + ".zip");
        Files.write(file, zip);
        return file;
    }

    private static List<String> names(String... values) {
        List<String> names = new ArrayList<>();
        for (String value : values) {
            names.add(value);
        }
        return names;
    }

    private static List<String> entryNames(ZipFile zip) {
        List<String> names = new ArrayList<>();
        Enumeration<? extends ZipEntry> entries = zip.entries();
        while (entries.hasMoreElements()) {
            names.add(entries.nextElement().getName());
        }
        return names;
    }

    private static String text(ZipFile zip, ZipEntry entry) throws IOException {
        assertNotNull(entry, "entry not found");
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
