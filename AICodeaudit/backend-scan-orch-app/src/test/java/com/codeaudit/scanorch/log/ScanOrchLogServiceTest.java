package com.codeaudit.scanorch.log;

import com.codeaudit.common.log.LogTail;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanOrchLogServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void readTail_scanLog() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        Files.write(logs.resolve("scan.log"), "pipeline-ok\n".getBytes(StandardCharsets.UTF_8));

        ScanOrchLogService svc = new ScanOrchLogService();
        ReflectionTestUtils.setField(svc, "resolvedLogDirProperty", logs.toString());
        svc.init();

        LogTail tail = svc.readTail("scan", LocalDate.now(), 100);
        assertEquals("pipeline-ok", tail.getContent());
        assertTrue(tail.getResolvedFiles().contains("scan.log"));
    }
}
