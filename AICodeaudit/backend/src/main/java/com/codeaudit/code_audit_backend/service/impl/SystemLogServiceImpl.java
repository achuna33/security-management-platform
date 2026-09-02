package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.SystemLogViewDTO;
import com.codeaudit.code_audit_backend.service.SystemLogService;
import com.codeaudit.code_audit_backend.utils.LogDirectoryResolver;
import org.apache.commons.io.input.ReversedLinesFileReader;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Service
public class SystemLogServiceImpl implements SystemLogService {

    private static final DateTimeFormatter ISO_DATE = DateTimeFormatter.ISO_LOCAL_DATE;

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
            resolvedLogDir = LogDirectoryResolver.resolve(logsDirectoryProperty);
        }
    }

    @Override
    public SystemLogViewDTO readTail(String type, LocalDate date, int maxLines) {
        String prefix;
        try {
            prefix = filePrefixForType(type);
        } catch (IllegalArgumentException e) {
            return SystemLogViewDTO.error("不支持的日志类型");
        }
        if (date == null) {
            date = LocalDate.now();
        }
        try {
            if (!Files.isDirectory(resolvedLogDir)) {
                return SystemLogViewDTO.error(
                        "日志目录不存在: " + resolvedLogDir.toAbsolutePath()
                                + "（请确认后端已启动且 install/native/setup-local.sh 已配置 app.logs.directory）");
            }
            List<Path> files = resolveLogFiles(date, prefix);
            if (files.isEmpty()) {
                return SystemLogViewDTO.ok("", Collections.emptyList());
            }
            List<String> names = files.stream()
                    .map(p -> p.getFileName().toString())
                    .collect(Collectors.toList());
            String content = tailMerged(files, maxLines);
            return SystemLogViewDTO.ok(content, names);
        } catch (IOException e) {
            return SystemLogViewDTO.error("读取日志失败: " + e.getMessage());
        }
    }

    private String filePrefixForType(String type) {
        if (type == null) {
            throw new IllegalArgumentException();
        }
        switch (type.toLowerCase(Locale.ROOT)) {
            case "error":
                return "error";
            case "audit":
                return "audit";
            case "info":
                return "system";
            case "codeql":
                return "codeql";
            case "scan":
                return "scan";
            case "vulnintel":
                return "vulnintel";
            case "ai":
                return "ai";
            default:
                throw new IllegalArgumentException();
        }
    }

    /**
     * Rolled files: prefix.yyyy-MM-dd.N.log (N ascending), then for "today" append prefix.log if present.
     */
    private List<Path> resolveLogFiles(LocalDate date, String prefix) throws IOException {
        LocalDate today = LocalDate.now();
        String ds = date.format(ISO_DATE);
        Pattern rollPattern = Pattern.compile("^" + Pattern.quote(prefix) + "\\." + Pattern.quote(ds) + "\\.(\\d+)\\.log$");

        List<PathWithIndex> rolled = new ArrayList<>();
        if (Files.isDirectory(resolvedLogDir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(resolvedLogDir)) {
                for (Path p : stream) {
                    if (!Files.isRegularFile(p)) {
                        continue;
                    }
                    String name = p.getFileName().toString();
                    Matcher m = rollPattern.matcher(name);
                    if (m.matches()) {
                        int idx = Integer.parseInt(m.group(1));
                        rolled.add(new PathWithIndex(p, idx));
                    }
                }
            }
        }
        rolled.sort(Comparator.comparingInt(a -> a.index));

        List<Path> result = new ArrayList<>();
        for (PathWithIndex e : rolled) {
            ensureUnderLogsRoot(e.path);
            result.add(e.path);
        }
        if (date.equals(today)) {
            Path active = resolvedLogDir.resolve(prefix + ".log");
            if (Files.isRegularFile(active)) {
                ensureUnderLogsRoot(active);
                result.add(active);
            }
        }
        return result;
    }

    private void ensureUnderLogsRoot(Path candidate) throws IOException {
        Path root = resolvedLogDir.toAbsolutePath().normalize();
        Path file = candidate.toAbsolutePath().normalize();
        if (!file.startsWith(root)) {
            throw new IOException("非法日志路径");
        }
    }

    private String tailMerged(List<Path> files, int maxLines) throws IOException {
        ArrayDeque<String> deque = new ArrayDeque<>();
        for (int fi = files.size() - 1; fi >= 0 && deque.size() < maxLines; fi--) {
            Path file = files.get(fi);
            try (ReversedLinesFileReader reader = new ReversedLinesFileReader(file.toFile(), StandardCharsets.UTF_8)) {
                String line;
                while (deque.size() < maxLines && (line = reader.readLine()) != null) {
                    deque.addFirst(line);
                }
            }
        }
        return String.join("\n", deque);
    }

    private static class PathWithIndex {
        final Path path;
        final int index;

        PathWithIndex(Path path, int index) {
            this.path = path;
            this.index = index;
        }
    }
}
