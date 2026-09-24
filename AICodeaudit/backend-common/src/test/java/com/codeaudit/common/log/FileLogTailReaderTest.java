package com.codeaudit.common.log;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileLogTailReaderTest {

    @TempDir
    Path tempDir;

    private final FileLogTailReader reader = new FileLogTailReader();

    @Test
    void read_mergesRolledPartsInOrder() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        LocalDate d = LocalDate.of(2026, 4, 1);
        Files.write(logs.resolve("error." + d + ".0.log"), "a\nb\n".getBytes(StandardCharsets.UTF_8));
        Files.write(logs.resolve("error." + d + ".1.log"), "c\nd\ne\n".getBytes(StandardCharsets.UTF_8));

        LogTail dto = reader.read(logs, "error", d, 3);
        assertEquals("c\nd\ne", dto.getContent());
        assertEquals(2, dto.getResolvedFiles().size());
    }

    @Test
    void read_todayUsesActiveFile() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        Files.write(logs.resolve("audit.log"), "one\ntwo\nthree\n".getBytes(StandardCharsets.UTF_8));

        LogTail dto = reader.read(logs, "audit", LocalDate.now(), 2);
        assertEquals("two\nthree", dto.getContent());
        assertTrue(dto.getResolvedFiles().contains("audit.log"));
    }

    @Test
    void read_invalidType() {
        LogTail dto = reader.read(tempDir, "unknown", LocalDate.now(), 100);
        assertEquals(FileLogTailReader.UNSUPPORTED_TYPE, dto.getMessage());
    }

    @Test
    void read_pastDateFallsBackToUnrolledActiveFile() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        // 模拟 SizeAndTimeBasedRollingPolicy 惰性滚动：跨天后无写入，
        // 昨天的行仍滞留在活跃 audit.log 中（与今天的新行混在一起）。
        LocalDate past = LocalDate.now().minusDays(1);
        String content = past + " 07:00:00.000 [] [main] INFO  demo - yesterday-start\n"
                + "java.lang.RuntimeException: boom\n"
                + "\tat com.example.Foo.bar(Foo.java:1)\n"
                + LocalDate.now() + " 01:00:00.000 [] [main] INFO  demo - today-start\n";
        Files.write(logs.resolve("audit.log"), content.getBytes(StandardCharsets.UTF_8));

        LogTail dto = reader.read(logs, "audit", past, 100);
        assertEquals(past + " 07:00:00.000 [] [main] INFO  demo - yesterday-start\n"
                + "java.lang.RuntimeException: boom\n"
                + "\tat com.example.Foo.bar(Foo.java:1)", dto.getContent());
        assertTrue(dto.getResolvedFiles().contains("audit.log"));
    }

    @Test
    void read_pastDateWithoutMatch_returnsEmpty() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        // 活跃文件里只有今天的行，且无目标日期的滚动文件
        Files.write(logs.resolve("system.log"),
                (LocalDate.now() + " 01:00:00.000 INFO today-only\n").getBytes(StandardCharsets.UTF_8));

        LogTail dto = reader.read(logs, "info", LocalDate.now().minusDays(1), 100);
        assertEquals("", dto.getContent());
        assertTrue(dto.getResolvedFiles().isEmpty());
    }

    @Test
    void read_pastDateFallsBackToJsonActiveFile() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        LocalDate past = LocalDate.now().minusDays(2);
        Files.write(logs.resolve("ai.log"), (
                "{\"@timestamp\":\"" + past + "T08:00:00.000+00:00\",\"message\":\"old\"}\n"
                + "{\"@timestamp\":\"" + LocalDate.now() + "T09:00:00.000+00:00\",\"message\":\"new\"}\n")
                .getBytes(StandardCharsets.UTF_8));

        LogTail dto = reader.read(logs, "ai", past, 100);
        assertEquals("{\"@timestamp\":\"" + past + "T08:00:00.000+00:00\",\"message\":\"old\"}", dto.getContent());
    }

    @Test
    void read_pastDateMergesRolledAndUnrolledActiveLines() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        LocalDate past = LocalDate.now().minusDays(1);
        Files.write(logs.resolve("error." + past + ".0.log"),
                (past + " 06:00:00.000 [] [main] ERROR demo - rolled\n").getBytes(StandardCharsets.UTF_8));
        Files.write(logs.resolve("error.log"),
                (past + " 23:00:00.000 [] [main] ERROR demo - unrolled\n").getBytes(StandardCharsets.UTF_8));

        LogTail dto = reader.read(logs, "error", past, 100);
        assertEquals(past + " 06:00:00.000 [] [main] ERROR demo - rolled\n"
                + past + " 23:00:00.000 [] [main] ERROR demo - unrolled", dto.getContent());
        assertEquals(2, dto.getResolvedFiles().size());
        // 滚动文件在前（旧），活跃文件在后（新）
        assertEquals("error." + past + ".0.log", dto.getResolvedFiles().get(0));
        assertEquals("error.log", dto.getResolvedFiles().get(1));
    }

    @Test
    void read_missingLogDirectory_returnsError() {
        Path missing = tempDir.resolve("no-such-logs-dir");
        LogTail dto = reader.read(missing, "error", LocalDate.now(), 100);
        assertTrue(dto.getMessage().contains("日志目录不存在"));
        assertTrue(dto.getMessage().contains(missing.toString()));
    }

    @Test
    void read_infoMapsToSystemPrefix() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        Files.write(logs.resolve("system.log"), "sys\n".getBytes(StandardCharsets.UTF_8));

        LogTail dto = reader.read(logs, "info", LocalDate.now(), 10);
        assertEquals("sys", dto.getContent());
    }

    @Test
    void routedToScanOrch_onlyScanFamily() {
        assertTrue(FileLogTailReader.routedToScanOrch("scan"));
        assertTrue(FileLogTailReader.routedToScanOrch("CODEQL"));
        assertTrue(FileLogTailReader.routedToScanOrch("vulnintel"));
        assertEquals(false, FileLogTailReader.routedToScanOrch("error"));
        assertEquals(false, FileLogTailReader.routedToScanOrch("ai"));
    }
}
