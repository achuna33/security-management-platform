package com.codeaudit.code_audit_backend.controller;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Python 跳转门面的归档条目定位：缺陷页传来的是 finding 相对路径（少 zip 顶层目录），
 * 精确未命中时按尾段匹配且必须唯一——同名条目不止一个就不猜。
 */
class PythonNavigationControllerTest {

    @TempDir
    Path tempDir;

    private Path archiveWith(String... entries) throws IOException {
        Path zip = tempDir.resolve("proj.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            for (int i = 0; i < entries.length; i += 2) {
                out.putNextEntry(new ZipEntry(entries[i]));
                out.write(entries[i + 1].getBytes(StandardCharsets.UTF_8));
                out.closeEntry();
            }
        }
        return zip;
    }

    @Test
    void relativePathIsResolvedByUniqueTail() throws IOException {
        Path zip = archiveWith(
                "proj/app/views.py", "def list_users(request):\n    return []\n",
                "proj/app/other.py", "x = 1\n");
        try (ZipFile archive = new ZipFile(zip.toFile())) {
            assertEquals("proj/app/other.py",
                    PythonNavigationController.uniqueEntryByTail(archive, "app/other.py").getName());
            assertEquals("proj/app/other.py",
                    PythonNavigationController.uniqueEntryByTail(archive, "app\\other.py").getName(),
                    "反斜杠归一");
            assertNull(PythonNavigationController.uniqueEntryByTail(archive, "app/missing.py"));
            assertNull(PythonNavigationController.uniqueEntryByTail(archive, "other.py"),
                    "裸文件名跨目录撞名概率高，不做尾段匹配");
        }
    }

    @Test
    void ambiguousTailRefusesInsteadOfPickingTheFirst() throws IOException {
        Path zip = archiveWith(
                "proj/app/views.py", "a\n",
                "docs/app/views.py", "b\n");
        try (ZipFile archive = new ZipFile(zip.toFile())) {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> PythonNavigationController.uniqueEntryByTail(archive, "app/views.py"));
            assertTrue(error.getMessage().contains("多个条目"));
            assertTrue(error.getMessage().contains("proj/app/views.py"));
            assertTrue(error.getMessage().contains("docs/app/views.py"));
        }
    }

    @Test
    void sourceSizeLimitMatchesTheWorkerInspectBudget() {
        assertEquals(512 * 1024, PythonNavigationController.MAX_PYTHON_SOURCE_BYTES,
                "与 python-analysis-worker inspect.MAX_SOURCE_BYTES 对齐");
    }
}
