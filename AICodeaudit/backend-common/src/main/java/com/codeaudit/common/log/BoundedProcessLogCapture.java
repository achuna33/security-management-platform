package com.codeaudit.common.log;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;

/**
 * 子进程输出有界捕获（worker 日志通道契约·CLI 通道统一件）。
 *
 * 行为约束（不变量，均有单测）：
 * <ul>
 *   <li>内存占用有界：仅保留尾部环形缓冲（tailLimitBytes），文件直写不经内存整存；</li>
 *   <li>文件有界：分段滚动（每段 maxFileBytes/maxSegments 字节），仅保留最近
 *       maxSegments 个文件（active + .1 … .N-1），更早内容删除并置 truncated
 *       （丢头部保尾部——排障最有价值的尾部始终在）；</li>
 *   <li>追加不清空：目标文件已存在（如 HTTP 通道已落的 worker 日志分段）时追加写，
 *       预存在字节数计入当前段限容（超限照常滚动）——CLI 通道不得抹掉其它通道分段；</li>
 *   <li>脱敏单点：所有入盘内容经 {@link RedactingWriter}；{@link #tail()} 同样脱敏；</li>
 *   <li>降级不毁任务：文件 IO 异常只置 {@link #isFileDegraded()}（尾部缓冲继续工作），
 *       捕获器任何路径不向上抛异常；子进程持续排水，防止管道写阻塞伪超时。</li>
 * </ul>
 */
public final class BoundedProcessLogCapture implements AutoCloseable {

    private final InputStream inputStream;
    private final Path file;
    private final long maxFileBytes;
    private final int maxSegments;
    private final long segmentBytes;
    private final long tailLimitBytes;
    private final List<RedactingWriter.Rule> extraRedactionRules;

    // 以下状态仅由排水线程写，awaitDrain 之后的读线程可见（join 建立 happens-before）
    private final Deque<byte[]> tailChunks = new ArrayDeque<>();
    private long tailBytes = 0;
    private long writtenBytes = 0;
    private long currentSegmentBytes = 0;
    private long totalBytes = 0;
    private boolean truncated;
    private boolean fileDegraded;
    private Writer writer;
    private Thread drainThread;

    public BoundedProcessLogCapture(InputStream inputStream,
                                    Path file,
                                    long maxFileBytes,
                                    int maxSegments,
                                    int tailLimitBytes,
                                    List<RedactingWriter.Rule> extraRedactionRules) {
        if (maxFileBytes <= 0 || maxSegments <= 0) {
            throw new IllegalArgumentException("maxFileBytes/maxSegments must be positive");
        }
        this.inputStream = inputStream;
        this.file = file;
        this.maxFileBytes = maxFileBytes;
        this.maxSegments = maxSegments;
        this.segmentBytes = Math.max(1024L, maxFileBytes / maxSegments);
        this.tailLimitBytes = tailLimitBytes <= 0 ? 4096 : tailLimitBytes;
        this.extraRedactionRules = extraRedactionRules;
    }

    /** 启动排水线程（防子进程管道写阻塞伪超时）。 */
    public BoundedProcessLogCapture start() {
        if (drainThread != null) {
            throw new IllegalStateException("already started");
        }
        openWriter();
        drainThread = new Thread(this::drain, "worker-log-capture-" + file.getFileName());
        drainThread.setDaemon(true);
        drainThread.start();
        return this;
    }

    private void drain() {
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            char[] chunk = new char[4096];
            int read;
            while ((read = reader.read(chunk)) >= 0) {
                totalBytes += read;
                offerTail(chunk, read);
                writeToFile(chunk, read);
            }
        } catch (IOException ignored) {
            // 进程被销毁时管道关闭属预期
        } finally {
            closeWriterQuietly();
        }
    }

    private void openWriter() {
        try {
            Files.createDirectories(file.getParent());
            long existingBytes = Files.exists(file) ? Files.size(file) : 0L;
            writer = newWriter();
            currentSegmentBytes = Math.min(existingBytes, segmentBytes);
        } catch (IOException e) {
            // 降级：文件不可写时仅保留内存尾部，任务不受影响
            writer = null;
            fileDegraded = true;
        }
    }

    private RedactingWriter newWriter() throws IOException {
        return new RedactingWriter(
                new BufferedWriter(Files.newBufferedWriter(file, StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND)),
                extraRedactionRules);
    }

    /**
     * 按段边界切分写入（单块吞整流也逐段滚动）。段满先滚动再写：写入永不因上限停止，
     * 总量由「段数 × 段大小」限容——保证不变量"丢头部保尾部"（尾部永远在最近段里）。
     */
    private void writeToFile(char[] chunk, int read) {
        int off = 0;
        while (off < read) {
            if (writer == null) {
                return;
            }
            if (currentSegmentBytes >= segmentBytes) {
                rotate();
                if (writer == null) {
                    return;
                }
            }
            int allowed = (int) Math.min(segmentBytes - currentSegmentBytes, read - off);
            if (allowed <= 0) {
                return;
            }
            try {
                writer.write(chunk, off, allowed);
            } catch (IOException e) {
                fileDegraded = true;
                closeWriterQuietly();
                writer = null;
                return;
            }
            off += allowed;
            writtenBytes += allowed;
            currentSegmentBytes += allowed;
        }
        // 逐块刷新：长驻 worker（如 vulnintel）排水的最新行不滞留在缓冲区
        if (writer != null) {
            try {
                writer.flush();
            } catch (IOException e) {
                fileDegraded = true;
                closeWriterQuietly();
                writer = null;
            }
        }
    }

    /** 段滚动：active → .1，.1 → .2 …，超出保留数的最新编号段删除。 */
    private void rotate() {
        try {
            closeWriterQuietly();
            for (int i = maxSegments - 1; i >= 1; i--) {
                Path from = segmentPath(i);
                if (!Files.exists(from)) {
                    continue;
                }
                if (i + 1 >= maxSegments) {
                    Files.deleteIfExists(from);
                } else {
                    Files.move(from, segmentPath(i + 1), StandardCopyOption.REPLACE_EXISTING);
                }
            }
            Files.move(file, segmentPath(1), StandardCopyOption.REPLACE_EXISTING);
            writer = newWriter();
            currentSegmentBytes = 0;
            truncated = true;
        } catch (IOException e) {
            fileDegraded = true;
            closeWriterQuietly();
            writer = null;
        }
    }

    private Path segmentPath(int index) {
        return file.resolveSibling(file.getFileName() + "." + index);
    }

    private void offerTail(char[] chunk, int read) {
        byte[] bytes = new String(chunk, 0, read).getBytes(StandardCharsets.UTF_8);
        tailChunks.addLast(bytes);
        tailBytes += bytes.length;
        while (tailBytes > tailLimitBytes && tailChunks.size() > 1) {
            byte[] dropped = tailChunks.removeFirst();
            tailBytes -= dropped.length;
        }
    }

    private void closeWriterQuietly() {
        if (writer != null) {
            try {
                writer.close();
            } catch (IOException ignored) {
                // 降级路径：关闭失败不再放大
            }
        }
    }

    /** 进程结束后调用：等待排水线程收尾（至多 drainTimeoutMillis）。 */
    public boolean awaitDrain(long drainTimeoutMillis) {
        if (drainThread == null) {
            return true;
        }
        try {
            drainThread.join(drainTimeoutMillis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        return !drainThread.isAlive();
    }

    /** 脱敏后的尾部文本（有界，供 error_message 并入）。 */
    public String tail() {
        StringBuilder sb = new StringBuilder();
        synchronized (tailChunks) {
            for (byte[] chunk : tailChunks) {
                sb.append(new String(chunk, StandardCharsets.UTF_8));
            }
        }
        return new RedactingWriter(new StringWriter(), extraRedactionRules).redact(sb.toString());
    }

    public boolean isTruncated() {
        return truncated;
    }

    public long totalBytes() {
        return totalBytes;
    }

    /** 文件降级（IO 错误）：调用方应标注"日志未采集：IO 错误"，任务不受影响。 */
    public boolean isFileDegraded() {
        return fileDegraded;
    }

    public Path file() {
        return file;
    }

    public String truncationNote() {
        if (truncated) {
            return "（输出超过上限被截断，总量 " + totalBytes + " 字符，文件保留最近段）";
        }
        return "";
    }

    @Override
    public void close() {
        awaitDrain(2000L);
    }
}
