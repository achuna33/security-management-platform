package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 回归现场：制品里有中文 Windows 压缩工具写出的 GBK 文件名。修改前，流式读取在第一个这样的名字处
 * 抛 IllegalArgumentException（malformed input off : 49），重试 3 次全部失败，整个扫描中止。
 */
class NestedArchiveEntryReaderTest {

    private static final Charset GBK = Charset.forName("GBK");
    private static final byte[] CLASS_BYTES = {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 34};
    private static final int ENTRY_LIMIT = 1024 * 1024;
    private static final long TOTAL_LIMIT = 16L * 1024 * 1024;

    @TempDir
    Path tempDir;

    @Test
    void streamingReadsGbkNamesAndNestedArchives() throws IOException {
        // 现场的形态：顶层是 GBK 名字（带 0x7075 扩展字段），嵌套 jar 里是正常的 ASCII 条目；
        // 另外放一个后缀是 .jar 但内容不是 zip 的条目（JDK 当空包处理，不抛异常）
        byte[] nestedJar = new RawZipBuilder()
                .utf8("com/example/Inner.class", CLASS_BYTES)
                .build();
        byte[] rawOuterName = "lib/内部依赖.jar".getBytes(GBK);
        Path file = write(new RawZipBuilder()
                .legacy("src/主类.java".getBytes(GBK), "class A {}".getBytes(StandardCharsets.UTF_8))
                .legacy(rawOuterName, RawZipBuilder.unicodePathExtra(rawOuterName, "lib/内部依赖.jar"), nestedJar)
                .utf8("src/App.java", "class App {}".getBytes(StandardCharsets.UTF_8))
                .utf8("fake.jar", "<html>not a zip</html>".getBytes(StandardCharsets.US_ASCII))
                .build());

        List<String> paths = new ArrayList<>();
        NestedArchiveEntryReader.processEntriesStreaming(file.toFile(),
                (path, bytes) -> paths.add(path), 2, ENTRY_LIMIT, TOTAL_LIMIT);

        assertEquals(3, paths.size(), String.valueOf(paths));
        assertTrue(paths.contains("src/主类.java"));
        assertTrue(paths.contains("lib/内部依赖.jar!com/example/Inner.class"));
        assertTrue(paths.contains("src/App.java"));
    }

    @Test
    void collectingReadsGbkNamesToo() throws IOException {
        Path file = write(new RawZipBuilder()
                .legacy("src/审核服务.java".getBytes(GBK), "class S {}".getBytes(StandardCharsets.UTF_8))
                .utf8("src/App.java", "class App {}".getBytes(StandardCharsets.UTF_8))
                .build());

        Map<String, byte[]> entries =
                NestedArchiveEntryReader.readClassAndJavaEntries(file.toFile(), 1, Collections.<String>emptyList());

        assertEquals(2, entries.size(), String.valueOf(entries.keySet()));
        assertEquals("class S {}", new String(entries.get("src/审核服务.java"), StandardCharsets.UTF_8));
    }

    @Test
    void callbackFailureCarriesTheRootCause() throws IOException {
        Path file = write(new RawZipBuilder().utf8("src/App.java", "x".getBytes(StandardCharsets.US_ASCII)).build());

        IOException error = assertThrows(IOException.class, () -> NestedArchiveEntryReader.processEntriesStreaming(
                file.toFile(),
                (path, bytes) -> {
                    throw new IllegalStateException("boom");
                }, 1, ENTRY_LIMIT, TOTAL_LIMIT));

        // 以前统一写成 callback processing failed，真实原因只在后端日志的堆栈里
        assertTrue(error.getMessage().contains("处理压缩包条目失败"), error.getMessage());
        assertTrue(error.getMessage().contains("boom"), error.getMessage());
        assertFalse("callback processing failed".equals(error.getMessage()));
    }

    @Test
    void budgetErrorsPassThroughUnchanged() throws IOException {
        Path file = write(new RawZipBuilder().utf8("src/App.java", "0123456789".getBytes(StandardCharsets.US_ASCII)).build());

        IOException error = assertThrows(IOException.class, () -> NestedArchiveEntryReader.processEntriesStreaming(
                file.toFile(), (path, bytes) -> { }, 1, 4, TOTAL_LIMIT));

        assertEquals("archive entry exceeds max size: 4", error.getMessage());
    }

    private Path write(byte[] zip) throws IOException {
        Path file = tempDir.resolve("artifact-" + System.nanoTime() + ".zip");
        Files.write(file, zip);
        return file;
    }
}
