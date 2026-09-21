package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.SystemLogViewDTO;
import com.codeaudit.code_audit_backend.service.ScanOrchLogClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SystemLogServiceImplTest {

    @TempDir
    Path tempDir;

    @Test
    void readTail_mergesRolledPartsInOrder() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        LocalDate d = LocalDate.of(2026, 4, 1);
        Files.write(logs.resolve("error." + d + ".0.log"), "a\nb\n".getBytes(StandardCharsets.UTF_8));
        Files.write(logs.resolve("error." + d + ".1.log"), "c\nd\ne\n".getBytes(StandardCharsets.UTF_8));

        SystemLogServiceImpl svc = new SystemLogServiceImpl(null);
        ReflectionTestUtils.setField(svc, "resolvedLogDir", logs);

        SystemLogViewDTO dto = svc.readTail("error", d, 3);
        assertEquals("c\nd\ne", dto.getContent());
        assertEquals(2, dto.getResolvedFiles().size());
    }

    @Test
    void readTail_todayUsesActiveFile() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        Files.write(logs.resolve("audit.log"), "one\ntwo\nthree\n".getBytes(StandardCharsets.UTF_8));

        SystemLogServiceImpl svc = new SystemLogServiceImpl(null);
        ReflectionTestUtils.setField(svc, "resolvedLogDir", logs);

        SystemLogViewDTO dto = svc.readTail("audit", LocalDate.now(), 2);
        assertEquals("two\nthree", dto.getContent());
        assertTrue(dto.getResolvedFiles().contains("audit.log"));
    }

    @Test
    void readTail_invalidType() {
        SystemLogServiceImpl svc = new SystemLogServiceImpl(null);
        ReflectionTestUtils.setField(svc, "resolvedLogDir", tempDir);

        SystemLogViewDTO dto = svc.readTail("unknown", LocalDate.now(), 100);
        assertEquals("不支持的日志类型", dto.getMessage());
    }

    @Test
    void readTail_missingLogDirectory_returnsError() {
        Path missing = tempDir.resolve("no-such-logs-dir");
        SystemLogServiceImpl svc = new SystemLogServiceImpl(null);
        ReflectionTestUtils.setField(svc, "resolvedLogDir", missing);

        SystemLogViewDTO dto = svc.readTail("error", LocalDate.now(), 100);
        assertTrue(dto.getMessage().contains("日志目录不存在"));
        assertTrue(dto.getMessage().contains(missing.toString()));
    }

    @Test
    void readTail_infoMapsToSystemPrefix() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        Files.write(logs.resolve("system.log"), "sys\n".getBytes(StandardCharsets.UTF_8));

        SystemLogServiceImpl svc = new SystemLogServiceImpl(null);
        ReflectionTestUtils.setField(svc, "resolvedLogDir", logs);

        SystemLogViewDTO dto = svc.readTail("info", LocalDate.now(), 10);
        assertEquals("sys", dto.getContent());
        assertEquals("platform", dto.getSource());
    }

    @Test
    void readTail_scanType_usesRemoteWhenConfigured() {
        ScanOrchLogClient client = org.mockito.Mockito.mock(ScanOrchLogClient.class);
        org.mockito.Mockito.when(client.isConfigured()).thenReturn(true);
        SystemLogViewDTO remote = SystemLogViewDTO.ok("remote-scan", java.util.Collections.singletonList("scan.log"));
        remote.setSource("scan-orch");
        org.mockito.Mockito.when(client.fetch(org.mockito.Mockito.eq("scan"), org.mockito.Mockito.any(), org.mockito.Mockito.eq(10)))
                .thenReturn(remote);

        SystemLogServiceImpl svc = new SystemLogServiceImpl(client);
        ReflectionTestUtils.setField(svc, "resolvedLogDir", tempDir);

        SystemLogViewDTO dto = svc.readTail("scan", LocalDate.now(), 10);
        assertEquals("remote-scan", dto.getContent());
        assertEquals("scan-orch", dto.getSource());
    }

    @Test
    void readTail_errorType_staysLocalEvenIfRemoteConfigured() throws Exception {
        Path logs = tempDir.resolve("logs");
        Files.createDirectories(logs);
        Files.write(logs.resolve("error.log"), "local-err\n".getBytes(StandardCharsets.UTF_8));

        ScanOrchLogClient client = org.mockito.Mockito.mock(ScanOrchLogClient.class);
        org.mockito.Mockito.when(client.isConfigured()).thenReturn(true);

        SystemLogServiceImpl svc = new SystemLogServiceImpl(client);
        ReflectionTestUtils.setField(svc, "resolvedLogDir", logs);

        SystemLogViewDTO dto = svc.readTail("error", LocalDate.now(), 10);
        assertEquals("local-err", dto.getContent());
        assertEquals("platform", dto.getSource());
        org.mockito.Mockito.verify(client, org.mockito.Mockito.never())
                .fetch(org.mockito.Mockito.anyString(), org.mockito.Mockito.any(), org.mockito.Mockito.anyInt());
    }
}
