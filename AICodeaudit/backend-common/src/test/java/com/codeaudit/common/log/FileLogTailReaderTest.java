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
