package com.codeaudit.scanorch.log;

import com.codeaudit.common.log.FileLogTailReader;
import com.codeaudit.common.log.LogTail;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;

@Service
public class ScanOrchLogService {

    private final FileLogTailReader reader = new FileLogTailReader();

    @Value("${app.logs.directory:${logging.file.path:logs}}")
    private String logsDirectoryProperty;

    @Value("${AICODEAUDIT_LOG_DIR:}")
    private String resolvedLogDirProperty;

    private Path resolvedLogDir;

    @PostConstruct
    public void init() {
        if (resolvedLogDirProperty != null && !resolvedLogDirProperty.trim().isEmpty()) {
            resolvedLogDir = Paths.get(resolvedLogDirProperty.trim()).normalize();
        } else {
            resolvedLogDir = com.codeaudit.scanorch.config.LogDirectoryEnvironmentPostProcessor
                    .resolve(logsDirectoryProperty);
        }
    }

    public LogTail readTail(String type, LocalDate date, int maxLines) {
        return reader.read(resolvedLogDir, type, date, maxLines);
    }

    Path resolvedLogDir() {
        return resolvedLogDir;
    }
}
