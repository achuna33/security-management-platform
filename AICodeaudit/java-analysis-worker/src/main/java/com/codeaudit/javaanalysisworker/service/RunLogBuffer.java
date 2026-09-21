package com.codeaudit.javaanalysisworker.service;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * 每 run 有界日志环（worker 日志通道）：行数+字节双上限，丢头保尾。
 * 供 GET /worker/v1/analysis-runs/{id}/logs 读取（编排侧终态拉取后落盘）。
 */
public final class RunLogBuffer {

    public static final int MAX_LINES = 2000;
    public static final int MAX_BYTES = 256 * 1024;

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    private final Object gate = new Object();
    private final Deque<String> lines = new ArrayDeque<String>();
    private long bytes;
    private boolean truncated;

    public void append(String line) {
        String stamped = "[" + LocalTime.now().format(TIME) + "] " + line;
        synchronized (gate) {
            lines.addLast(stamped);
            bytes += stamped.length();
            while ((lines.size() > MAX_LINES || bytes > MAX_BYTES) && lines.size() > 1) {
                String dropped = lines.removeFirst();
                bytes -= dropped.length();
                truncated = true;
            }
        }
    }

    /** @return [尾部行, 是否发生过截断] */
    public List<String> tail(int maxLines) {
        synchronized (gate) {
            int take = Math.min(Math.max(maxLines, 1), lines.size());
            List<String> result = new ArrayList<String>(take);
            int skip = lines.size() - take;
            int index = 0;
            for (String line : lines) {
                if (index++ >= skip) {
                    result.add(line);
                }
            }
            return result;
        }
    }

    public boolean isTruncated() {
        synchronized (gate) {
            return truncated;
        }
    }
}
