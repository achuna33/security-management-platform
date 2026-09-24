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

    /** 文本行首时间戳：`yyyy-MM-dd HH:mm:ss.SSS ...` */
    private static final Pattern TEXT_LINE_DATE = Pattern.compile("^(\\d{4}-\\d{2}-\\d{2}) ");
    /** JSON 行（LogstashEncoder）内的 @timestamp 键，取其前 10 位日期。 */
    private static final String JSON_TIMESTAMP_KEY = "\"@timestamp\":\"";
    private static final Pattern ISO_DATE_PREFIX = Pattern.compile("\\d{4}-\\d{2}-\\d{2}");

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
            LocalDate today = LocalDate.now();
            List<Path> files = resolveRolledFiles(logDir, date, prefix);
            Path active = logDir.resolve(prefix + ".log");
            List<String> activeMatchedLines = Collections.<String>emptyList();
            if (Files.isRegularFile(active)) {
                ensureUnderLogsRoot(logDir, active);
                if (date.equals(today)) {
                    files.add(active);
                } else if (maxLines > 0) {
                    // SizeAndTimeBasedRollingPolicy 只在跨天后的首次写入才滚动；
                    // 低流量日志的历史行可能仍滞留在活跃文件中，按行首日期过滤兜底。
                    activeMatchedLines = filterLinesByDate(active, date);
                }
            }
            List<String> names = new ArrayList<String>(files.size());
            for (Path p : files) {
                names.add(p.getFileName().toString());
            }
            if (!activeMatchedLines.isEmpty()) {
                names.add(active.getFileName().toString());
            }
            String content = tailMerged(files, activeMatchedLines, maxLines);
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
     * Rolled files: prefix.yyyy-MM-dd.N.log (N ascending). 活跃文件由调用方按日期另行处理。
     */
    private List<Path> resolveRolledFiles(Path logDir, LocalDate date, String prefix) throws IOException {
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
        return result;
    }

    /**
     * 保留行首时间戳为指定日期的日志块；时间戳之后的续行（如堆栈）跟随所属块保留。
     */
    private List<String> filterLinesByDate(Path file, LocalDate date) throws IOException {
        String ds = date.format(ISO_DATE);
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        List<String> out = new ArrayList<String>();
        String blockDate = null;
        for (String line : lines) {
            String d = extractLineDate(line);
            if (d != null) {
                blockDate = d;
            }
            if (ds.equals(blockDate)) {
                out.add(line);
            }
        }
        return out;
    }

    /** 提取行首日期（yyyy-MM-dd）；非时间戳起始行返回 null。文本与 JSON 两种格式均支持。 */
    static String extractLineDate(String line) {
        if (line == null || line.isEmpty()) {
            return null;
        }
        if (line.charAt(0) == '{') {
            int i = line.indexOf(JSON_TIMESTAMP_KEY);
            if (i >= 0) {
                int s = i + JSON_TIMESTAMP_KEY.length();
                if (s + 10 <= line.length()
                        && ISO_DATE_PREFIX.matcher(line.substring(s, s + 10)).matches()) {
                    return line.substring(s, s + 10);
                }
            }
            return null;
        }
        Matcher m = TEXT_LINE_DATE.matcher(line);
        return m.find() ? m.group(1) : null;
    }

    private void ensureUnderLogsRoot(Path logDir, Path candidate) throws IOException {
        Path root = logDir.toAbsolutePath().normalize();
        Path file = candidate.toAbsolutePath().normalize();
        if (!file.startsWith(root)) {
            throw new IOException("非法日志路径");
        }
    }

    /**
     * 从新到旧合并取尾：{@code newestVirtualLines}（活跃文件中过滤出的目标日期行，时间上最新）
     * 优先，其后依次回溯各滚动文件。
     */
    private String tailMerged(List<Path> files, List<String> newestVirtualLines, int maxLines) throws IOException {
        ArrayDeque<String> deque = new ArrayDeque<String>();
        for (int i = newestVirtualLines.size() - 1; i >= 0 && deque.size() < maxLines; i--) {
            deque.addFirst(newestVirtualLines.get(i));
        }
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
