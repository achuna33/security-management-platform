package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelSyncRun;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelSyncRunRepository;
import com.codeaudit.common.log.BoundedProcessLogCapture;
import com.codeaudit.common.log.RedactingWriter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.FileTime;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * worker 日志存储（通道契约·编排侧统一落盘，ADR-1/ADR-3）：
 * <ul>
 *   <li>文件：{@code <dir>/<owner>-<id>.log[.N]}（owner=task|vulnintel，taskId 为主键）；</li>
 *   <li>CLI 通道：{@link BoundedProcessLogCapture} 直写（脱敏单点在其内部）；</li>
 *   <li>HTTP 通道：{@link #saveHttpPull} 以 engine+source 分段追加，重复拉取幂等覆盖同段；</li>
 *   <li>生命周期=拥有者（红线 2）：每日+启动清理（owner 终态且超保留期，或 owner 已删除）；
 *       目录总量超 cap 时按最旧删除兜底（红线 4 双保险）；</li>
 *   <li>降级：任何存储 IO 失败只记日志并返回缺失，不影响任务主流程。</li>
 * </ul>
 * M1 过渡：scan-orch-app 最小装配下仓库 bean 不存在，经 ObjectProvider 可选注入，
 * 缺席时清理退化为按文件修改时间（域归属 ADR-8 不受影响）。
 */
@Slf4j
@Component
public class WorkerLogStore {

    public static final String OWNER_TASK = "task";
    public static final String OWNER_VULNINTEL = "vulnintel";

    /** 通道失败分段 source（{@link #saveChannelFailure}）：与正常 http 分段互不覆盖。 */
    public static final String SOURCE_SPAWN_FAILED = "spawn";
    public static final String SOURCE_SUBMIT_FAILED = "submit";
    public static final String SOURCE_LOG_PULL_FAILED = "log-pull";
    /** 轮询阶段失败：提交成功后 GET 状态失败（worker 崩溃重启 conn refused / run 状态丢失 404）。 */
    public static final String SOURCE_POLL_FAILED = "poll";

    private static final Pattern UNSAFE_FILENAME_CHARS = Pattern.compile("[^A-Za-z0-9_-]");
    private static final Pattern FILENAME_PATTERN = Pattern.compile("^(task|vulnintel)-(.+)\\.log(\\.\\d+)?$");

    private final ObjectProvider<AuditTaskRepository> taskRepositoryProvider;
    private final ObjectProvider<VulnIntelSyncRunRepository> vulnintelRunRepositoryProvider;

    // 字段默认值与 @Value 注解默认一致：Spring 环境下注入覆盖；非 Spring 构造（测试工厂）保持可用
    @Value("${app.worker-log.directory:${app.logs.directory:${logging.file.path:logs}}/worker}")
    private String directory = "logs/worker";

    @Value("${app.worker-log.max-file-bytes:5242880}")
    private long maxFileBytes = 5242880L;

    @Value("${app.worker-log.segments:2}")
    private int segments = 2;

    @Value("${app.worker-log.tail-bytes:4096}")
    private int tailBytes = 4096;

    @Value("${app.worker-log.retention-days:7}")
    private int retentionDays = 7;

    @Value("${app.worker-log.dir-cap-bytes:536870912}")
    private long dirCapBytes = 536870912L;

    @Value("${app.worker-log.fetch-max-lines:5000}")
    private int fetchMaxLines = 5000;

    /** 保留天数（读取端用它解释「为什么没有日志」）。 */
    public int getRetentionDays() {
        return Math.max(1, retentionDays);
    }

    /** 该时间点之后没有新活动的日志，是否已过保留期并被清理。 */
    public boolean isBeyondRetention(java.time.LocalDateTime lastActivityAt) {
        return lastActivityAt != null
                && lastActivityAt.isBefore(java.time.LocalDateTime.now().minusDays(getRetentionDays()));
    }

    public WorkerLogStore(ObjectProvider<AuditTaskRepository> taskRepositoryProvider,
                          ObjectProvider<VulnIntelSyncRunRepository> vulnintelRunRepositoryProvider) {
        this.taskRepositoryProvider = taskRepositoryProvider;
        this.vulnintelRunRepositoryProvider = vulnintelRunRepositoryProvider;
    }

    /** 测试/工具用工厂：指定目录与上限，仓库缺席（清理退化为按文件年龄）。 */
    public static WorkerLogStore forDirectory(String directory) {
        return forDirectory(directory, emptyProvider(), emptyProvider());
    }

    /** 测试用工厂：可注入仓库 provider（终态清理判定走真实路径）。 */
    static WorkerLogStore forDirectory(String directory,
                                       ObjectProvider<AuditTaskRepository> taskRepositoryProvider,
                                       ObjectProvider<VulnIntelSyncRunRepository> vulnintelRunRepositoryProvider) {
        WorkerLogStore store = new WorkerLogStore(taskRepositoryProvider, vulnintelRunRepositoryProvider);
        store.directory = directory;
        return store;
    }

    private static <T> ObjectProvider<T> emptyProvider() {
        return new ObjectProvider<T>() {
            @Override
            public T getObject() {
                throw new UnsupportedOperationException("no repository available");
            }

            @Override
            public T getObject(Object... args) {
                throw new UnsupportedOperationException("no repository available");
            }

            @Override
            public T getIfAvailable() {
                return null;
            }

            @Override
            public T getIfUnique() {
                return null;
            }
        };
    }

    // ------------------------------------------------------------------ 写路径

    /** CLI 通道：创建有界捕获器（文件位置由本 store 决定）。 */
    public BoundedProcessLogCapture newCapture(java.io.InputStream inputStream, String owner, String id) {
        return new BoundedProcessLogCapture(
                inputStream, captureFile(owner, id), maxFileBytes, segments, tailBytes, null);
    }

    /**
     * HTTP 通道：以 engine+source 分段追加（幂等——重复拉取仅替换同分段，
     * 其它引擎分段保留；新块落到文件末尾=最新）。
     * 脱敏在本方法单点执行（与 CLI 通道一致，B2 红线）。
     */
    public synchronized void saveHttpPull(String owner, String id, String engine,
                                          String source, String text, boolean truncatedByWorker) {
        try {
            Path file = captureFile(owner, id);
            Files.createDirectories(file.getParent());
            String marker = segmentMarker(engine, source);
            String redacted = text == null ? "" : redact(text);
            String existing = Files.exists(file)
                    ? new String(Files.readAllBytes(file), StandardCharsets.UTF_8) : "";
            // 仅摘除同 marker 的旧分段（到下一个分段头为止），其它引擎分段不动
            int start = existing.indexOf(marker);
            if (start >= 0) {
                int nextMarker = existing.indexOf("\n=== engine=", start + marker.length());
                int end = nextMarker >= 0 ? nextMarker + 1 : existing.length();
                existing = existing.substring(0, start) + existing.substring(end);
            }
            String block = marker + "\n# collectedAt=" + LocalDateTime.now()
                    + " truncated=" + truncatedByWorker + "\n" + redacted + "\n";
            String merged = existing + block;
            // 总量上限：保尾部
            if (merged.length() > maxFileBytes) {
                merged = "…（前文超限截断）\n" + merged.substring(merged.length() - (int) maxFileBytes);
            }
            Files.write(file, merged.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            log.warn("[WorkerLog] HTTP 拉取日志落盘失败 owner={} id={} engine={}: {}",
                    owner, id, engine, e.getMessage());
        }
    }

    public static String segmentMarker(String engine, String source) {
        return "=== engine=" + safeToken(engine) + " source=" + safeToken(source) + " ===";
    }

    /**
     * 通道失败事件落盘（无进程流的失败：CLI spawn 失败、HTTP 提交失败、日志拉取失败等）。
     * 复用 {@link #saveHttpPull} 的脱敏/幂等分段/容量上限；source 用 SOURCE_SPAWN_FAILED /
     * SOURCE_SUBMIT_FAILED / SOURCE_LOG_PULL_FAILED，与正常 http 分段互不覆盖。
     */
    public void saveChannelFailure(String owner, String id, String engine, String source, String detail) {
        String body = "# event=channel-failure\n"
                + (detail == null || detail.trim().isEmpty() ? "(无失败详情)" : detail.trim());
        saveHttpPull(owner, id, engine, source, body, false);
    }

    // ------------------------------------------------------------------ 读路径

    /** 读取 owner 日志尾部（归并分段，过滤后取末 N 行；读取永不越出 worker 目录）。 */
    public Optional<WorkerLogView> read(String owner, String id, Integer tailLines) {
        int limit = tailLines == null || tailLines <= 0 ? 1000 : Math.min(tailLines, fetchMaxLines);
        Path base = captureFile(owner, id);
        List<Path> ordered = orderedSegments(base);
        if (ordered.isEmpty()) {
            return Optional.empty();
        }
        boolean truncated = ordered.size() > 1;
        ArrayDeque<String> lines = new ArrayDeque<>();
        try {
            for (Path segment : ordered) {
                try (BufferedReader reader = Files.newBufferedReader(segment, StandardCharsets.UTF_8)) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        lines.addLast(line);
                        if (lines.size() > limit) {
                            lines.removeFirst();
                        }
                    }
                }
            }
        } catch (IOException e) {
            log.warn("[WorkerLog] 读取失败 owner={} id={}: {}", owner, id, e.getMessage());
            return Optional.empty();
        }
        return Optional.of(new WorkerLogView(String.join("\n", lines) + "\n", truncated, lines.size()));
    }

    /** 分段按时间序（旧→新）：.N-1 … .1 base；不存在任何文件返回空。 */
    private List<Path> orderedSegments(Path base) {
        List<Path> result = new ArrayList<>();
        for (int i = segments - 1; i >= 1; i--) {
            Path older = base.resolveSibling(base.getFileName() + "." + i);
            if (Files.exists(older)) {
                result.add(older);
            }
        }
        if (Files.exists(base)) {
            result.add(base);
        }
        return result;
    }

    // ------------------------------------------------------------------ 清理与容量

    /** 每日清理（红线 2：生命周期=拥有者；终态+超保留期，或 owner 已删除）。 */
    @Scheduled(cron = "${app.worker-log.cleanup-cron:0 0 2 * * *}")
    public void cleanupExpired() {
        cleanupOnce();
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        cleanupOnce();
        enforceCapacity();
    }

    int cleanupOnce() {
        Path dir = directory();
        if (!Files.isDirectory(dir)) {
            return 0;
        }
        int deleted = 0;
        try (Stream<Path> files = Files.list(dir)) {
            for (Path file : (Iterable<Path>) files::iterator) {
                if (!Files.isRegularFile(file)) {
                    continue;
                }
                if (shouldDelete(file)) {
                    try {
                        Files.deleteIfExists(file);
                        deleted++;
                    } catch (IOException e) {
                        log.warn("[WorkerLog] 清理失败 {}: {}", file, e.getMessage());
                    }
                }
            }
        } catch (IOException e) {
            log.warn("[WorkerLog] 清理扫描失败: {}", e.getMessage());
            return deleted;
        }
        if (deleted > 0) {
            log.info("[WorkerLog] 清理过期 worker 日志 {} 个", deleted);
        }
        return deleted;
    }

    private boolean shouldDelete(Path file) {
        String name = file.getFileName().toString();
        java.util.regex.Matcher matcher = FILENAME_PATTERN.matcher(name);
        if (!matcher.matches()) {
            // 非本 store 命名的遗留文件（如旧 php-worker-output-*）：按修改时间兜底清理
            return isOlderThanRetention(file);
        }
        String owner = matcher.group(1);
        String rawId = matcher.group(2).replaceFirst("\\.\\d+$", "");
        Long numericId = parseLongOrNull(rawId);
        if (OWNER_TASK.equals(owner)) {
            AuditTaskRepository repository = taskRepositoryProvider.getIfAvailable();
            if (repository != null && numericId != null) {
                Optional<AuditTask> task = repository.findById(numericId);
                if (!task.isPresent()) {
                    return true; // 任务已删除：无孤儿（红线 2）
                }
                AuditTask.TaskStatus status = task.get().getStatus();
                if (status == AuditTask.TaskStatus.pending || status == AuditTask.TaskStatus.running) {
                    return false; // 运行中任务的日志永不删
                }
                LocalDateTime ended = task.get().getEndTime();
                return ended != null && ended.isBefore(LocalDateTime.now().minusDays(retentionDays));
            }
        } else if (OWNER_VULNINTEL.equals(owner) && vulnintelRunRepositoryProvider.getIfAvailable() != null) {
            VulnIntelSyncRunRepository repository = vulnintelRunRepositoryProvider.getIfAvailable();
            if (numericId != null) {
                Optional<VulnIntelSyncRun> run = repository.findById(numericId);
                if (!run.isPresent()) {
                    return true;
                }
                LocalDateTime finished = run.get().getFinishedAt();
                return finished != null && finished.isBefore(LocalDateTime.now().minusDays(retentionDays));
            }
        }
        // 仓库不可用（或 id 非数字）时退化为按文件年龄
        return isOlderThanRetention(file);
    }

    /** 目录总量兜底：超 cap 按最旧删除（红线 4 第二保险；删除后记告警级日志）。 */
    public synchronized void enforceCapacity() {
        Path dir = directory();
        if (!Files.isDirectory(dir)) {
            return;
        }
        try (Stream<Path> files = Files.list(dir)) {
            List<Path> regular = new ArrayList<>();
            long total = 0;
            for (Path p : (Iterable<Path>) files::iterator) {
                if (Files.isRegularFile(p)) {
                    regular.add(p);
                    total += Files.size(p);
                }
            }
            if (total <= dirCapBytes) {
                return;
            }
            log.warn("[WorkerLog] 目录总量 {} 超过上限 {}，按最旧删除", total, dirCapBytes);
            regular.sort(Comparator.comparingLong(this::lastModifiedMillis));
            for (Path p : regular) {
                if (total <= dirCapBytes) {
                    break;
                }
                try {
                    long size = Files.size(p);
                    Files.deleteIfExists(p);
                    total -= size;
                } catch (IOException ignored) {
                    // 兜底路径：单个删除失败继续下一个
                }
            }
        } catch (IOException e) {
            log.warn("[WorkerLog] 容量兜底扫描失败: {}", e.getMessage());
        }
    }

    // ------------------------------------------------------------------ 工具

    Path directory() {
        return Paths.get(directory);
    }

    /** 文件路径：owner 白名单 + id 白名单化（读取永不越出 worker 目录的不变量入口）。 */
    Path captureFile(String owner, String id) {
        String safeOwner = OWNER_TASK.equals(owner) ? OWNER_TASK
                : OWNER_VULNINTEL.equals(owner) ? OWNER_VULNINTEL : "misc";
        return directory().resolve(safeOwner + "-" + sanitize(id) + ".log");
    }

    public static String sanitize(String id) {
        if (id == null || id.isEmpty()) {
            return "unknown";
        }
        return UNSAFE_FILENAME_CHARS.matcher(id).replaceAll("_");
    }

    /**
     * CLI/HTTP 通道共用的日志归属键（ADR-3：taskId 为主键）。
     * 任务上下文缺席（手工调用）时退化为 runId/manual。
     */
    public static String taskLogId(com.codeaudit.code_audit_backend.analysis.AnalysisRequest request) {
        if (request != null && request.getTaskId() != null) {
            return String.valueOf(request.getTaskId());
        }
        if (request != null && request.getAnalysisRunId() != null && !request.getAnalysisRunId().isEmpty()) {
            return "run-" + sanitize(request.getAnalysisRunId());
        }
        return "manual";
    }

    private static String safeToken(String token) {
        return token == null ? "unknown" : UNSAFE_FILENAME_CHARS.matcher(token).replaceAll("_");
    }

    private static Long parseLongOrNull(String raw) {
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private boolean isOlderThanRetention(Path file) {
        return lastModifiedMillis(file) < System.currentTimeMillis() - retentionDays * 86_400_000L;
    }

    private long lastModifiedMillis(Path file) {
        try {
            FileTime time = Files.getLastModifiedTime(file);
            return time.toMillis();
        } catch (IOException e) {
            return System.currentTimeMillis();
        }
    }

    private static String redact(String text) {
        return new RedactingWriter(new StringWriter()).redact(text);
    }

    /** 读取结果（内容已脱敏——写入路径单点保证）。 */
    public static final class WorkerLogView {
        private final String content;
        private final boolean truncated;
        private final int lineCount;

        public WorkerLogView(String content, boolean truncated, int lineCount) {
            this.content = content;
            this.truncated = truncated;
            this.lineCount = lineCount;
        }

        public String getContent() {
            return content;
        }

        public boolean isTruncated() {
            return truncated;
        }

        public int getLineCount() {
            return lineCount;
        }
    }
}
