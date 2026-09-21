package com.codeaudit.common.log;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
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

/**
 * 按类型与日期读取滚动日志文件尾部。无第三方依赖，供 platform-core 与 scan-orch 共用。
 */
public final class FileLogTailReader {

    public static final String SOURCE_PLATFORM = "platform";
    public static final String SOURCE_SCAN_ORCH = "scan-orch";
    public static final String UNSUPPORTED_TYPE = "不支持的日志类型";

    private static final DateTimeFormatter ISO_DATE = DateTimeFormatter.ISO_LOCAL_DATE;

    public LogTail read(Path logDir, String type, LocalDate date, int maxLines) {
        String prefix;
        try {
            prefix = filePrefixForType(type);
        } catch (IllegalArgumentException e) {
            return LogTail.error(UNSUPPORTED_TYPE);
        }
        if (date == null) {
            date = LocalDate.now();
        }
        if (logDir == null) {
            return LogTail.error("日志目录不存在");
        }
        try {
            if (!Files.isDirectory(logDir)) {
                return LogTail.error(
                        "日志目录不存在: " + logDir.toAbsolutePath()
                                + "（请确认服务已启动且 app.logs.directory 已配置）");
            }
            List<Path> files = resolveLogFiles(logDir, date, prefix);
            if (files.isEmpty()) {
                return LogTail.ok("", Collections.<String>emptyList());
            }
            List<String> names = new ArrayList<String>(files.size());
            for (Path p : files) {
                names.add(p.getFileName().toString());
            }
            String content = tailMerged(files, maxLines);
            return LogTail.ok(content, names);
        } catch (IOException e) {
            return LogTail.error("读取日志失败: " + e.getMessage());
        }
    }

    public static boolean routedToScanOrch(String type) {
        if (type == null) {
            return false;
        }
        String t = type.toLowerCase(Locale.ROOT);
        return "scan".equals(t) || "codeql".equals(t) || "vulnintel".equals(t);
    }

    static String filePrefixForType(String type) {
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
    private List<Path> resolveLogFiles(Path logDir, LocalDate date, String prefix) throws IOException {
        LocalDate today = LocalDate.now();
        String ds = date.format(ISO_DATE);
        Pattern rollPattern = Pattern.compile("^" + Pattern.quote(prefix) + "\\." + Pattern.quote(ds) + "\\.(\\d+)\\.log$");

        List<PathWithIndex> rolled = new ArrayList<PathWithIndex>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(logDir)) {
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
        Collections.sort(rolled, new Comparator<PathWithIndex>() {
            @Override
            public int compare(PathWithIndex a, PathWithIndex b) {
                return Integer.compare(a.index, b.index);
            }
        });

        List<Path> result = new ArrayList<Path>();
        for (PathWithIndex e : rolled) {
            ensureUnderLogsRoot(logDir, e.path);
            result.add(e.path);
        }
        if (date.equals(today)) {
            Path active = logDir.resolve(prefix + ".log");
            if (Files.isRegularFile(active)) {
                ensureUnderLogsRoot(logDir, active);
                result.add(active);
            }
        }
        return result;
    }

    private void ensureUnderLogsRoot(Path logDir, Path candidate) throws IOException {
        Path root = logDir.toAbsolutePath().normalize();
        Path file = candidate.toAbsolutePath().normalize();
        if (!file.startsWith(root)) {
            throw new IOException("非法日志路径");
        }
    }

    private String tailMerged(List<Path> files, int maxLines) throws IOException {
        ArrayDeque<String> deque = new ArrayDeque<String>();
        for (int fi = files.size() - 1; fi >= 0 && deque.size() < maxLines; fi--) {
            Path file = files.get(fi);
            List<String> chunk = tailFile(file, maxLines - deque.size());
            for (int i = chunk.size() - 1; i >= 0; i--) {
                deque.addFirst(chunk.get(i));
            }
        }
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (String line : deque) {
            if (!first) {
                sb.append('\n');
            }
            first = false;
            sb.append(line);
        }
        return sb.toString();
    }

    /**
     * 从文件末尾读取最多 {@code maxLines} 行（UTF-8）。末尾换行不产生空行。
     */
    List<String> tailFile(Path file, int maxLines) throws IOException {
        ArrayDeque<String> deque = new ArrayDeque<String>();
        if (maxLines <= 0) {
            return Collections.emptyList();
        }
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            long length = raf.length();
            if (length <= 0) {
                return Collections.emptyList();
            }
            long pos = length - 1;
            ByteArrayOutputStream reversed = new ByteArrayOutputStream();
            boolean sawContent = false;
            while (pos >= 0 && deque.size() < maxLines) {
                raf.seek(pos);
                int b = raf.read();
                if (b == '\n') {
                    if (sawContent) {
                        deque.addFirst(decodeReversed(reversed));
                        reversed.reset();
                    }
                    sawContent = false;
                } else if (b == '\r') {
                    // skip CR in CRLF
                } else {
                    reversed.write(b);
                    sawContent = true;
                }
                pos--;
            }
            if (sawContent && deque.size() < maxLines) {
                deque.addFirst(decodeReversed(reversed));
            }
        }
        return new ArrayList<String>(deque);
    }

    private static String decodeReversed(ByteArrayOutputStream reversed) {
        byte[] buf = reversed.toByteArray();
        for (int i = 0, j = buf.length - 1; i < j; i++, j--) {
            byte tmp = buf[i];
            buf[i] = buf[j];
            buf[j] = tmp;
        }
        return new String(buf, StandardCharsets.UTF_8);
    }

    private static final class PathWithIndex {
        final Path path;
        final int index;

        PathWithIndex(Path path, int index) {
            this.path = path;
            this.index = index;
        }
    }
}
