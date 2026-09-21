package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.SystemLogViewDTO;
import com.codeaudit.code_audit_backend.service.ScanOrchLogClient;
import com.codeaudit.code_audit_backend.service.SystemLogService;
import com.codeaudit.code_audit_backend.utils.LogDirectoryResolver;
import com.codeaudit.common.log.FileLogTailReader;
import com.codeaudit.common.log.LogTail;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;

@Service
public class SystemLogServiceImpl implements SystemLogService {

    private final FileLogTailReader reader = new FileLogTailReader();
    private final ScanOrchLogClient scanOrchLogClient;

    @Value("${app.logs.directory:${logging.file.path:logs}}")
    private String logsDirectoryProperty;

    @Value("${AICODEAUDIT_LOG_DIR:}")
    private String resolvedLogDirProperty;

    private Path resolvedLogDir;

    public SystemLogServiceImpl(ScanOrchLogClient scanOrchLogClient) {
        this.scanOrchLogClient = scanOrchLogClient;
    }

    @PostConstruct
    public void init() {
        if (resolvedLogDirProperty != null && !resolvedLogDirProperty.trim().isEmpty()) {
            resolvedLogDir = Paths.get(resolvedLogDirProperty.trim()).normalize();
        } else {
            resolvedLogDir = LogDirectoryResolver.resolve(logsDirectoryProperty);
        }
    }

    @Override
    public SystemLogViewDTO readTail(String type, LocalDate date, int maxLines) {
        if (date == null) {
            date = LocalDate.now();
        }
        if (FileLogTailReader.routedToScanOrch(type) && scanOrchLogClient != null && scanOrchLogClient.isConfigured()) {
            return scanOrchLogClient.fetch(type, date, maxLines);
        }
        LogTail tail = reader.read(resolvedLogDir, type, date, maxLines);
        if (tail.isError()) {
            return SystemLogViewDTO.error(tail.getMessage());
        }
        SystemLogViewDTO dto = SystemLogViewDTO.ok(tail.getContent(), tail.getResolvedFiles());
        dto.setSource(FileLogTailReader.SOURCE_PLATFORM);
        return dto;
    }
}
