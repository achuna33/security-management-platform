package com.audit.service;

import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.stream.Stream;

@Service
public class LogService {
    private static final List<String> SUPPORTED_TYPES = Arrays.asList("info", "error");
    private static final DateTimeFormatter DATE_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd");
    private static final Path LOG_DIR = Paths.get("logs").toAbsolutePath().normalize();
    private static final int MAX_PAGE_SIZE = 1000;
    private static final int MAX_SAFE_ALL_LINES = 5000;

    public List<String> getSupportedTypes() {
        return SUPPORTED_TYPES;
    }

    public LogPageResult getLogs(String type, String date, int page, int size) throws IOException {
        if (!SUPPORTED_TYPES.contains(type)) {
            throw new IllegalArgumentException("Unsupported log type: " + type);
        }
        if (page < 0 || size <= 0 || size > MAX_PAGE_SIZE) {
            throw new IllegalArgumentException("Invalid page/size");
        }

        Path target = resolveLogPath(type, date);
        if (!Files.exists(target)) {
            return new LogPageResult(0, page, size, 0, Collections.emptyList());
        }

        long total = countLines(target);
        if (total == 0) {
            return new LogPageResult(0, page, size, 0, Collections.emptyList());
        }

        int startFromEnd = page * size;
        if (startFromEnd >= total) {
            int totalPages = (int) Math.ceil((double) total / size);
            return new LogPageResult((int) total, page, size, totalPages, Collections.emptyList());
        }

        int linesNeeded = (int) Math.min(total, startFromEnd + size);
        List<String> tail = readLastLines(target, linesNeeded);
        int windowStart = Math.max(0, tail.size() - size);
        List<String> lines = new ArrayList<>(tail.subList(windowStart, tail.size()));
        Collections.reverse(lines);

        int totalPages = (int) Math.ceil((double) total / size);
        return new LogPageResult((int) total, page, size, totalPages, lines);
    }

    public LogPageResult getRecentLogs(String type, String date, int size, boolean requestAll) throws IOException {
        if (!SUPPORTED_TYPES.contains(type)) {
            throw new IllegalArgumentException("Unsupported log type: " + type);
        }

        int effectiveSize = requestAll ? MAX_SAFE_ALL_LINES : size;
        if (effectiveSize <= 0 || effectiveSize > MAX_SAFE_ALL_LINES) {
            throw new IllegalArgumentException("Invalid size");
        }

        Path target = resolveLogPath(type, date);
        if (!Files.exists(target)) {
            return new LogPageResult(0, 0, effectiveSize, 1, Collections.emptyList(), false, MAX_SAFE_ALL_LINES);
        }

        long total = countLines(target);
        if (total == 0) {
            return new LogPageResult(0, 0, effectiveSize, 1, Collections.emptyList(), false, MAX_SAFE_ALL_LINES);
        }

        int readCount = (int) Math.min(total, effectiveSize);
        List<String> tail = readLastLines(target, readCount);
        List<String> lines = new ArrayList<>(tail);
        Collections.reverse(lines);

        boolean capped = requestAll && total > MAX_SAFE_ALL_LINES;
        return new LogPageResult((int) total, 0, effectiveSize, 1, lines, capped, MAX_SAFE_ALL_LINES);
    }

    private long countLines(Path path) throws IOException {
        try (Stream<String> lines = Files.lines(path, StandardCharsets.UTF_8)) {
            return lines.count();
        }
    }

    private List<String> readLastLines(Path path, int maxLines) throws IOException {
        Deque<String> buffer = new ArrayDeque<>(maxLines);
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (buffer.size() == maxLines) {
                    buffer.removeFirst();
                }
                buffer.addLast(line);
            }
        }
        return new ArrayList<>(buffer);
    }

    private Path resolveLogPath(String type, String date) {
        String fileName;
        if (date == null || date.trim().isEmpty()) {
            fileName = type + ".log";
        } else {
            try {
                LocalDate parsed = LocalDate.parse(date, DATE_FORMATTER);
                if (parsed.equals(LocalDate.now())) {
                    fileName = type + ".log";
                } else {
                    fileName = type + "." + parsed.format(DATE_FORMATTER) + ".log";
                }
            } catch (DateTimeParseException e) {
                throw new IllegalArgumentException("Invalid date format, expected yyyy-MM-dd");
            }
        }
        Path target = LOG_DIR.resolve(fileName).toAbsolutePath().normalize();
        if (!target.startsWith(LOG_DIR)) {
            throw new IllegalArgumentException("Invalid log path");
        }
        return target;
    }

    public static class LogPageResult {
        private final int totalLines;
        private final int page;
        private final int size;
        private final int totalPages;
        private final List<String> lines;
        private final boolean capped;
        private final int capLimit;

        public LogPageResult(int totalLines, int page, int size, int totalPages, List<String> lines) {
            this(totalLines, page, size, totalPages, lines, false, MAX_SAFE_ALL_LINES);
        }

        public LogPageResult(int totalLines, int page, int size, int totalPages, List<String> lines, boolean capped, int capLimit) {
            this.totalLines = totalLines;
            this.page = page;
            this.size = size;
            this.totalPages = totalPages;
            this.lines = lines;
            this.capped = capped;
            this.capLimit = capLimit;
        }

        public int getTotalLines() {
            return totalLines;
        }

        public int getPage() {
            return page;
        }

        public int getSize() {
            return size;
        }

        public int getTotalPages() {
            return totalPages;
        }

        public List<String> getLines() {
            return lines;
        }

        public boolean isCapped() {
            return capped;
        }

        public int getCapLimit() {
            return capLimit;
        }
    }
}
