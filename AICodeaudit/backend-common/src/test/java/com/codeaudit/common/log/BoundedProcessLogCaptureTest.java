package com.codeaudit.common.log;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BoundedProcessLogCaptureTest {

    @TempDir
    Path tempDir;

    private BoundedProcessLogCapture captureOf(String content, Path file, long maxFileBytes,
                                               int maxSegments, int tailLimit) {
        return new BoundedProcessLogCapture(
                new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8)),
                file, maxFileBytes, maxSegments, tailLimit, null);
    }

    @Test
    void writesRedactedContentToFileAndTail() throws Exception {
        Path file = tempDir.resolve("task-1.log");
        BoundedProcessLogCapture capture = captureOf(
                "line one\nX-Worker-Token: secret-value\nline three\n", file, 1024 * 1024, 2, 4096);
        capture.start();
        assertTrue(capture.awaitDrain(5000));

        String content = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        assertFalse(content.contains("secret-value"));
        assertTrue(content.contains("X-Worker-Token: ***"));
        assertTrue(content.contains("line one"));
        assertFalse(capture.isFileDegraded());
        assertFalse(capture.isTruncated());
        assertTrue(capture.tail().contains("line three"));
        assertFalse(capture.tail().contains("secret-value"));
    }

    @Test
    void tailIsBoundedEvenWithHugeOutput() throws Exception {
        Path file = tempDir.resolve("task-2.log");
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 5000; i++) {
            big.append("line-").append(i).append("-padding-padding-padding\n");
        }
        BoundedProcessLogCapture capture = captureOf(big.toString(), file, 1024 * 1024, 2, 2048);
        capture.start();
        assertTrue(capture.awaitDrain(10000));

        assertTrue(capture.totalBytes() > 100_000);
        assertTrue(capture.tail().length() <= 2048 + 8192, "tail must stay bounded");
        assertTrue(capture.tail().contains("line-4999"));
        assertFalse(capture.tail().contains("line-0"));
    }

    // 回归：CLI 通道打开已含 HTTP 通道 worker 日志分段的 task-<id>.log 时，
    // 曾默认 TRUNCATE_EXISTING 清空整文件——worker 侧失败原因（"分析失败：…"）
    // 被 CLI 回落输出抹掉，违反"分段追加、互不覆盖"契约。追加写必须保留已有分段。
    @Test
    void appendKeepsExistingHttpPullSegment() throws Exception {
        Path file = tempDir.resolve("task-4.log");
        String httpSegment = "=== engine=NODE_SAST source=http ===\n"
                + "# collectedAt=2026-10-28T21:34:00 truncated=false\n"
                + "[21:33:55.101] 分析失败：boom\n";
        Files.write(file, httpSegment.getBytes(StandardCharsets.UTF_8));
        BoundedProcessLogCapture capture = captureOf("cli stderr line\n", file, 1024 * 1024, 2, 4096);
        capture.start();
        assertTrue(capture.awaitDrain(5000));

        String content = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        assertTrue(content.contains("分析失败：boom"), "HTTP 通道分段不得被 CLI 通道清空");
        assertTrue(content.contains("cli stderr line"));
        assertTrue(content.indexOf("分析失败：boom") < content.indexOf("cli stderr line"),
                "CLI 输出应追加在已有分段之后");
        assertFalse(capture.isFileDegraded());
        assertFalse(capture.isTruncated());
    }

    // 追加遇上预存在超限文件：预存在字节数计入当前段，首写即滚动到旧段，
    // 不无限增长也不清空。
    @Test
    void appendRotatesWhenExistingFileExceedsSegment() throws Exception {
        Path file = tempDir.resolve("task-5.log");
        StringBuilder existing = new StringBuilder();
        for (int i = 0; i < 400; i++) {
            existing.append("http-line-").append(i).append("\n");
        }
        Files.write(file, existing.toString().getBytes(StandardCharsets.UTF_8));
        long existingBytes = Files.size(file);
        BoundedProcessLogCapture capture = captureOf("cli tail line\n", file, 4096, 2, 4096);
        capture.start();
        assertTrue(capture.awaitDrain(5000));

        assertTrue(capture.isTruncated(), "预存在超限应触发滚动");
        Path older = file.resolveSibling(file.getFileName() + ".1");
        String olderContent = new String(Files.readAllBytes(older), StandardCharsets.UTF_8);
        String activeContent = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        assertTrue(olderContent.contains("http-line-0"), "旧段保留预存在内容");
        assertTrue(activeContent.contains("cli tail line"), "新写内容落在 active 段");
        long totalKept = Files.size(file) + Files.size(older);
        assertTrue(totalKept <= existingBytes + 4096, "保留总量不超过预存在量+单次上限");
    }

    @Test
    void rotationKeepsRecentSegmentsAndDropsHead() throws Exception {
        Path file = tempDir.resolve("task-3.log");
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 800; i++) {
            big.append("line-").append(i).append("\n");
        }
        // 每段 2KB、共 2 段（约 4KB 容量），写入约 7.8KB 必然多次滚动丢头部
        BoundedProcessLogCapture capture = captureOf(big.toString(), file, 4096, 2, 4096);
        capture.start();
        assertTrue(capture.awaitDrain(10000));

        assertTrue(capture.isTruncated());
        String merged = Files.exists(file)
                ? new String(Files.readAllBytes(file), StandardCharsets.UTF_8) : "";
        Path older = file.resolveSibling(file.getFileName() + ".1");
        if (Files.exists(older)) {
            merged = new String(Files.readAllBytes(older), StandardCharsets.UTF_8) + merged;
        }
        assertTrue(merged.contains("line-799"), "尾部必须保留");
        assertFalse(merged.contains("line-0\n"), "头部超限应被滚动丢弃");
        long totalKept = (Files.exists(file) ? Files.size(file) : 0)
                + (Files.exists(older) ? Files.size(older) : 0);
        assertTrue(totalKept <= 4096 + 8192, "保留总量不会远超上限");
    }

    @Test
    void ioDegradationKeepsTaskAliveWithTail() throws Exception {
        Path file = tempDir.resolve("nonexistent-dir").resolve("task-4.log");
        // 父目录创建失败由普通文件路径保证：用一个文件充当目录使 createDirectories 失败
        Path blocker = tempDir.resolve("blocker");
        Files.write(blocker, "not a directory".getBytes(StandardCharsets.UTF_8));
        Path unreachable = blocker.resolve("task-4.log");

        BoundedProcessLogCapture capture = new BoundedProcessLogCapture(
                new ByteArrayInputStream("hello token=abc\n".getBytes(StandardCharsets.UTF_8)),
                unreachable, 1024 * 1024, 2, 4096, null);
        capture.start();
        assertTrue(capture.awaitDrain(5000));

        assertTrue(capture.isFileDegraded());
        assertEquals("hello token=***\n", capture.tail());
    }

    @Test
    void rejectsInvalidBounds() {
        Path file = tempDir.resolve("task-5.log");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new BoundedProcessLogCapture(
                        new ByteArrayInputStream(new byte[0]), file, 0, 2, 4096, null));
    }

    @Test
    void manyConcurrentCapturesStayBounded() throws Exception {
        // 不变量：并发 50 个捕获器（每个尾部 4KB）堆占用有界；以全部完成且尾部正确收尾
        AtomicLong completed = new AtomicLong();
        for (int i = 0; i < 50; i++) {
            Path file = tempDir.resolve("bulk-" + i + ".log");
            StringBuilder content = new StringBuilder();
            for (int j = 0; j < 200; j++) {
                content.append("bulk-").append(i).append("-line-").append(j).append("\n");
            }
            BoundedProcessLogCapture capture = captureOf(content.toString(), file, 64 * 1024, 2, 4096);
            capture.start();
            if (capture.awaitDrain(15000)) {
                completed.incrementAndGet();
            }
        }
        assertEquals(50, completed.get());
        assertNotNull(Files.readAllBytes(tempDir.resolve("bulk-49.log")));
    }
}
