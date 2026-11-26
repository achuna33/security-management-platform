package com.codeaudit.code_audit_backend.export.report;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 代码规模统计。用真实 zip（不 mock 归档会话）锁定「按语言识别源文件 + 流式数行 + 排除目录」的整体口径，
 * 以及读取上限与不可用情形。
 */
class ProjectCodeStatsServiceTest {

    @TempDir
    Path uploadRoot;

    private ProjectCodeStatsService service;

    @BeforeEach
    void setUp() {
        service = new ProjectCodeStatsService();
        ReflectionTestUtils.setField(service, "uploadFilePath", uploadRoot.toString());
    }

    // ------------------------------------------------------------------
    // 数行
    // ------------------------------------------------------------------

    @Test
    void countLines_countsPhysicalLinesAndNonBlankLines() throws IOException {
        assertLines("", 0, 0);
        assertLines("a\n", 1, 1);
        // 末尾没有换行的最后一行也算一行
        assertLines("a\n\nb", 3, 2);
        assertLines("a\r\nb\r\n", 2, 2);
        assertLines("   \n\t\n \r\n", 3, 0);
        assertLines("x", 1, 1);
        assertLines("\n\n\n", 3, 0);
    }

    @Test
    void countLines_isEncodingIndependent() throws IOException {
        // 只逐字节找换行符与空白：GBK / 带 BOM 的 UTF-8 结果一致
        String text = "class A {\n    // 中文注释\n}\n";
        long[] gbk = ProjectCodeStatsService.countLines(
                new ByteArrayInputStream(text.getBytes(Charset.forName("GBK"))));
        long[] utf8 = ProjectCodeStatsService.countLines(
                new ByteArrayInputStream(("\uFEFF" + text).getBytes(StandardCharsets.UTF_8)));
        assertEquals(3, gbk[0]);
        assertEquals(3, gbk[1]);
        assertEquals(3, utf8[0]);
        assertEquals(3, utf8[1]);
    }

    @Test
    void countLines_spansReadBufferBoundaries() throws IOException {
        // 70000 字节跨多个 64KB 读缓冲；奇数位是换行，每个字节都是内容
        byte[] content = new byte[70000];
        for (int i = 0; i < content.length; i++) {
            content[i] = (byte) (i % 2 == 0 ? 'x' : '\n');
        }
        long[] counted = ProjectCodeStatsService.countLines(new ByteArrayInputStream(content));
        assertEquals(35000, counted[0]);
        assertEquals(35000, counted[1]);
    }

    // ------------------------------------------------------------------
    // 源文件识别
    // ------------------------------------------------------------------

    @Test
    void sourceEntry_followsLanguageAndSkipsVendoredOrGeneratedCode() {
        Set<String> java = ProjectCodeStatsService.extensionsFor("java源码");
        Set<String> cpp = ProjectCodeStatsService.extensionsFor("cpp");

        assertTrue(ProjectCodeStatsService.isSourceEntry("src/main/java/A.java", java));
        assertTrue(ProjectCodeStatsService.isSourceEntry("lib/x.kt", java));
        assertFalse(ProjectCodeStatsService.isSourceEntry("src/main/web/App.vue", java), "Java 项目不统计前端文件");
        assertTrue(ProjectCodeStatsService.isSourceEntry("core/a.hpp", cpp));
        assertFalse(ProjectCodeStatsService.isSourceEntry("core/a.hpp", java));

        assertFalse(ProjectCodeStatsService.isSourceEntry("node_modules/pkg/index.js", java));
        assertFalse(ProjectCodeStatsService.isSourceEntry("web/static/Node_Modules/x.js",
                ProjectCodeStatsService.extensionsFor("javascript")), "目录名不区分大小写");
        assertFalse(ProjectCodeStatsService.isSourceEntry("vendor/github.com/x/a.go",
                ProjectCodeStatsService.extensionsFor("go")));
        assertFalse(ProjectCodeStatsService.isSourceEntry("target/classes/A.java", java));
        assertFalse(ProjectCodeStatsService.isSourceEntry("web/static/app.min.js",
                ProjectCodeStatsService.extensionsFor("javascript")));
        assertFalse(ProjectCodeStatsService.isSourceEntry("noext/A", java));
        assertFalse(ProjectCodeStatsService.isSourceEntry("trailing/A.", java));

        // 未知语言：所有已知语言的源文件都算
        Set<String> unknown = ProjectCodeStatsService.extensionsFor("kotlin");
        assertTrue(ProjectCodeStatsService.isSourceEntry("a/B.cs", unknown));
        assertTrue(ProjectCodeStatsService.isSourceEntry("a/B.py", unknown));
    }

    // ------------------------------------------------------------------
    // 整体统计（真实 zip）
    // ------------------------------------------------------------------

    @Test
    void measure_countsSourceFilesOfTheProjectLanguage() throws IOException {
        zip("a1111111-1111-1111-1111-111111111111.zip", entries(
                "src/a/A.java", "class A {\n    int x = 1;\n\n}\n",
                "src/a/B.java", "class B {\n}\n// 末尾没有换行",
                "src/test/a/ATest.java", "class ATest {\n}\n",
                "web/static/app.min.js", "var a=1;\n",
                "node_modules/dep/index.js", "var b=2;\n",
                "target/classes/A.class", "not counted"));

        ProjectCodeStats stats = service.measure("java源码", "a1111111-1111-1111-1111-111111111111");

        assertTrue(stats.isAvailable());
        assertEquals(3, stats.getSourceFiles());
        // A.java 4 行（3 非空）+ B.java 3 行（3 非空）+ ATest.java 2 行（2 非空）
        assertEquals(9, stats.getTotalLines());
        assertEquals(8, stats.getNonBlankLines());
        assertFalse(stats.isTruncated());
        assertEquals("源文件 3 个 · 9 行", stats.scaleText());
        assertEquals("源文件 3 个，共 9 行，其中非空 8 行", stats.detailText());
    }

    @Test
    void measure_countsEachLanguageByItsOwnExtensions() throws IOException {
        zip("c3333333-3333-3333-3333-333333333333.zip", entries(
                "src/App.tsx", "export const a = 1;\n",
                "src/ui/Button.vue", "<template>\n</template>\n",
                "core/util.cpp", "int main() {\n}\n",
                "core/util.h", "#pragma once\n"));

        ProjectCodeStats js = service.measure("javascript", "c3333333-3333-3333-3333-333333333333");
        ProjectCodeStats cpp = service.measure("cpp", "c3333333-3333-3333-3333-333333333333");

        assertEquals(2, js.getSourceFiles());
        assertEquals(3, js.getTotalLines());
        assertEquals(2, cpp.getSourceFiles());
        assertEquals(3, cpp.getTotalLines());
    }

    @Test
    void measure_resolvesFileUuidStoredWithoutExtension() throws IOException {
        // ProjectConfig 历史数据只存不带扩展名的 UUID，归档会话按前缀在目录里找实际文件
        zip("d4444444-4444-4444-4444-444444444444.zip", entries("A.java", "class A {}\n"));

        ProjectCodeStats stats = service.measure("java", "d4444444-4444-4444-4444-444444444444");

        assertTrue(stats.isAvailable());
        assertEquals(1, stats.getSourceFiles());
    }

    @Test
    void measure_reportsWhyItIsUnavailableInsteadOfFailing() {
        assertEquals("字节码制品不含源码，不统计代码行数",
                service.measure("java字节码", "x.zip").getReason());
        assertEquals("未找到项目代码包", service.measure("java", "  ").getReason());
        assertEquals("未找到项目代码包", service.measure("java", null).getReason());
        assertEquals("项目代码包不存在或无法读取",
                service.measure("java", "00000000-0000-0000-0000-000000000000").getReason());
    }

    @Test
    void measure_reportsWhenTheArchiveHasNoSourceFiles() throws IOException {
        zip("e5555555-5555-5555-5555-555555555555.zip", entries("README.md", "# demo\n"));

        ProjectCodeStats stats = service.measure("java", "e5555555-5555-5555-5555-555555555555");

        assertTrue(stats.isAvailable());
        assertEquals(0, stats.getSourceFiles());
        assertEquals("未发现源码文件", stats.scaleText());
    }

    @Test
    void measure_stopsAndFlagsTruncationOnceTheReadLimitIsHit() throws IOException {
        zip("f6666666-6666-6666-6666-666666666666.zip", entries(
                "a/A.java", "class A {}\n",
                "a/B.java", "class B {}\n",
                "a/C.java", "class C {}\n"));
        // 上限 2 个文件：读到第 2 个即停，第 3 个不再读
        service.maxSourceFiles = 2;

        ProjectCodeStats stats = service.measure("java", "f6666666-6666-6666-6666-666666666666");

        assertTrue(stats.isTruncated());
        assertEquals(2, stats.getSourceFiles());
        assertTrue(stats.detailText().endsWith("（超出读取上限，结果不完整）"), stats.detailText());
    }

    @Test
    void measure_cachesTheResultForTheSameArchive() throws IOException {
        String uuid = "99999999-9999-9999-9999-999999999999";
        zip(uuid + ".zip", entries("a/A.java", "class A {}\n"));

        ProjectCodeStats first = service.measure("java", uuid);
        Files.delete(uploadRoot.resolve(uuid + ".zip"));

        // 代码包已被删除，但同一代码包的统计结果在缓存有效期内直接复用
        assertSame(first, service.measure("java", uuid));
        assertTrue(first.isAvailable());
    }

    @Test
    void measure_cachesByLanguageBecauseTheCountingScopeDiffers() throws IOException {
        String uuid = "88888888-8888-8888-8888-888888888888";
        zip(uuid + ".zip", entries("a/A.java", "class A {}\n", "b/B.py", "x = 1\n"));

        assertEquals(1, service.measure("java", uuid).getSourceFiles());
        assertEquals(1, service.measure("python", uuid).getSourceFiles());
        assertEquals(2, service.measure("unknown-lang", uuid).getSourceFiles());
    }

    // ------------------------------------------------------------------
    // 构造辅助
    // ------------------------------------------------------------------

    private static void assertLines(String text, long expectedTotal, long expectedNonBlank) throws IOException {
        long[] counted = ProjectCodeStatsService.countLines(
                new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
        assertEquals(expectedTotal, counted[0], "总行数: " + text);
        assertEquals(expectedNonBlank, counted[1], "非空行数: " + text);
    }

    /** 条目名与内容的交替列表。 */
    private static Map<String, String> entries(String... nameAndText) {
        Map<String, String> entries = new LinkedHashMap<String, String>();
        for (int i = 0; i < nameAndText.length; i += 2) {
            entries.put(nameAndText[i], nameAndText[i + 1]);
        }
        return entries;
    }

    /** 往 uploadRoot 写一个 zip。 */
    private void zip(String fileName, Map<String, String> entries) throws IOException {
        Path file = uploadRoot.resolve(fileName);
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(file))) {
            for (Map.Entry<String, String> entry : entries.entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey()));
                zip.write(entry.getValue().getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
    }
}
