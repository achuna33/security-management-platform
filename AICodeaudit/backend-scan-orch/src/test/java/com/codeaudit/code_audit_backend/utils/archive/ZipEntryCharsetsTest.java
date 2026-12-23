package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 条目名解码口径：现场制品的形态是「GBK 名字 + 不打标志位」，资源管理器右键压缩的形态是
 * 「GBK 名字 + 不打标志位 + 无扩展字段」，Linux / macOS 工具的形态是「UTF-8 名字，标志位可打可不打」。
 * 四种都要读对，且任何情况都不抛异常。
 */
class ZipEntryCharsetsTest {

    private static final Charset GBK = Charset.forName("GBK");
    private static final Charset NAMES = ZipEntryCharsets.ZIP_ENTRY_NAMES;

    @TempDir
    Path tempDir;

    @Test
    void asciiAndUtf8NamesDecodeAsIs() {
        assertEquals("webapps/WEB-INF/web.xml", ZipEntryCharsets.decodeName(ascii("webapps/WEB-INF/web.xml")));
        assertEquals("流程/审核测试.js", ZipEntryCharsets.decodeName("流程/审核测试.js".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void plainGbkNameFallsBackToGb18030() {
        // 现场报错的那一个：前 47 个字节是 ASCII，第 49 个字节是没有前导的 UTF-8 续字节
        byte[] raw = "webapps/eportal/uiFramework/activitiProcess/zhy一级审核.bpmn".getBytes(GBK);

        assertEquals("webapps/eportal/uiFramework/activitiProcess/zhy一级审核.bpmn", ZipEntryCharsets.decodeName(raw));
    }

    @Test
    void gbkBytesThatHappenToBeValidUtf8DecodeAsUtf8LikeJdkDoes() {
        // 「一」的 GBK 编码 D2 BB 恰好是一个合法的 UTF-8 双字节序列（解出来是 U+04BB）。
        // 未打标志位时无从区分，口径是 UTF-8 优先，结果与 JDK 相同——不会比修改前更差，但也纠正不了
        assertEquals("\u04BB.txt", ZipEntryCharsets.decodeName("一.txt".getBytes(GBK)));
    }

    @Test
    void undecodableNameBecomesReplacementCharacters() {
        // 0xFF 在 UTF-8 和 GB18030 里都不是合法的首字节
        String resolved = ZipEntryCharsets.decodeName(new byte[] {'a', (byte) 0xFF, (byte) 0xFE, 'b'});

        assertTrue(resolved.startsWith("a") && resolved.endsWith("b"), resolved);
        assertTrue(resolved.indexOf('\uFFFD') >= 0, "expected replacement characters in: " + resolved);
    }

    @Test
    void decoderBehavesTheSameHoweverTheJdkHandsItTheBytes() {
        // 新版 JDK 的 zip 读取器走 CharsetDecoder.decode(ByteBuffer)，JDK 8 走 new String(bytes, charset)
        byte[] raw = "流程/审核测试.js".getBytes(GBK);

        assertEquals("流程/审核测试.js", new String(raw, NAMES));
        try {
            assertEquals("流程/审核测试.js", NAMES.newDecoder().decode(ByteBuffer.wrap(raw)).toString());
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new AssertionError("decoder must never report malformed input", e);
        }
        // JDK 的读取器解码前会把解码器设成「遇错即报」，解码器不能因此变严格
        try {
            assertEquals("流程/审核测试.js", NAMES.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw)).toString());
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new AssertionError("decoder must ignore the strict error actions", e);
        }
    }

    @Test
    void zipInputStreamReadsEveryNameForm() throws IOException {
        byte[] zip = new RawZipBuilder()
                .utf8("src/main/java/App.java", "class App {}".getBytes(StandardCharsets.UTF_8))
                .legacy("流程/审核测试.js".getBytes(GBK), "var a = 1;".getBytes(StandardCharsets.UTF_8))
                .legacy("webapps/eportal/activitiProcess/zhy一级审核.bpmn".getBytes(GBK), "<x/>".getBytes(StandardCharsets.UTF_8))
                .build();

        List<String[]> read = new ArrayList<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip), NAMES)) {
            for (ZipEntry entry; (entry = in.getNextEntry()) != null; ) {
                read.add(new String[] {entry.getName(), new String(readAll(in), StandardCharsets.UTF_8)});
                in.closeEntry();
            }
        }

        assertEquals(3, read.size());
        assertEquals("src/main/java/App.java", read.get(0)[0]);
        assertEquals("流程/审核测试.js", read.get(1)[0]);
        assertEquals("var a = 1;", read.get(1)[1]);
        assertEquals("webapps/eportal/activitiProcess/zhy一级审核.bpmn", read.get(2)[0]);
    }

    @Test
    void zipFileEnumeratesEveryNameFormAndAgreesWithTheStream() throws IOException {
        byte[] zip = new RawZipBuilder()
                .utf8("流程/带标志位.txt", "flagged utf8".getBytes(StandardCharsets.UTF_8))
                .legacy("单节点审核.txt".getBytes(GBK), "plain gbk".getBytes(StandardCharsets.UTF_8))
                .legacy("流程/".getBytes(GBK), new byte[0])
                .build();
        Path file = tempDir.resolve("mixed.zip");
        Files.write(file, zip);

        List<String> streamNames = new ArrayList<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip), NAMES)) {
            for (ZipEntry entry; (entry = in.getNextEntry()) != null; ) {
                streamNames.add(entry.getName());
                in.closeEntry();
            }
        }
        List<ZipEntry> entries = new ArrayList<>();
        try (ZipFile open = new ZipFile(file.toFile(), NAMES)) {
            Enumeration<? extends ZipEntry> enumerated = open.entries();
            while (enumerated.hasMoreElements()) {
                entries.add(enumerated.nextElement());
            }
            // ASCII 与带 UTF-8 标志位的名字：任何 JDK 上都转得回原字节
            assertEquals("flagged utf8", text(open, open.getEntry("流程/带标志位.txt")));
        }

        List<String> fileNames = new ArrayList<>();
        for (ZipEntry entry : entries) {
            fileNames.add(entry.getName());
        }
        assertEquals(streamNames, fileNames);
        assertEquals("流程/", entries.get(2).getName());
        assertTrue(entries.get(2).isDirectory());
    }

    @Test
    void rawZipFileLooksUpGbkNamesOnlyWhereTheJdkComparesDecodedNames() throws IOException {
        Path file = tempDir.resolve("gbk.zip");
        Files.write(file, new RawZipBuilder()
                .legacy("单节点审核.txt".getBytes(GBK), "plain gbk".getBytes(StandardCharsets.UTF_8))
                .build());

        try (ZipFile open = new ZipFile(file.toFile(), NAMES)) {
            if (JdkZipLookupSupport.byDecodedName()) {
                assertEquals("plain gbk", text(open, open.getEntry("单节点审核.txt")));
            } else {
                // JDK 12 及更早：按名字取条目要把名字转回字节再比对，GBK 字节转不回去。
                // 随机读取因此不直接用它，走 ArchiveZips.open
                assertNull(open.getEntry("单节点审核.txt"));
            }
        }
    }

    private static byte[] ascii(String name) {
        return name.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[256];
        for (int n; (n = in.read(buffer)) != -1; ) {
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }

    private static String text(ZipFile zip, ZipEntry entry) throws IOException {
        return new String(readAll(zip.getInputStream(entry)), StandardCharsets.UTF_8);
    }
}
