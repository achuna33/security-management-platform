package com.codeaudit.code_audit_backend.scan;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 语言 worker 扫描段进度桥接（进度细化 2026-11-16）。
 *
 * <p>背景：Java/Go 深审走 worker 客户端轮询、Python/Node/C# 走阻塞式单次 HTTP，
 * 这五种引擎在 SAST 段（时长最长的阶段）此前零上报——进度条从 46% 静止到 78%。
 * 本桥接以「耗时渐近估算」填补：percent = 46 + 32×(1−e^(−t/10min))，渐近逼近
 * 但永不到达 78（worker 完成后真实 78 顺利通过 {@link DbScanProgressReporter}
 * 单调守卫）；detail 带引擎标签/worker 状态/已耗时并标注估算，随节流间隔变化
 * 必然穿透去重守卫落库，顺带刷新 last_heartbeat_at 强化孤儿任务判定。</p>
 *
 * <p>两种驱动形态：轮询型（JavaDeep/GoDeep 的 collectBlocking 每轮调用
 * {@link #tick(String)}，无额外线程）与阻塞 POST 型（Python/Node/C# 用
 * {@link #startWithTicker} 内部 daemon ticker）。reporter 为 null（无任务上下文，
 * 如独立调用/测试）时实例静默直通，不产生任何写。上报失败只记 debug，绝不阻断扫描。</p>
 */
public final class WorkerPhaseProgressBridge implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(WorkerPhaseProgressBridge.class);

    /** SAST 段窗口：与 ScanPipelineWorker 的 SAST_SCAN 46→78 对齐；渐近估算永不到达 cap。 */
    static final int BASE_PERCENT = 46;
    static final int CAP_PERCENT = 78;
    static final int MAX_REPORT_PERCENT = CAP_PERCENT - 1;
    /** 渐近时间常数：10 分钟走完约 63% 窗口，30 分钟约 95%。 */
    static final long EXPECTED_DURATION_MS = 10 * 60 * 1000L;
    /** 节流：最小写库间隔（worker 状态轮询间隔可低至百毫秒级，不能每轮都写）。 */
    static final long MIN_TICK_INTERVAL_MS = 15 * 1000L;

    private final ScanProgressReporter reporter;
    private final String engineLabel;
    private final long startedAt = System.currentTimeMillis();
    /** 初始化为 startedAt：首个 tick 在 15s 后放行（46% 刚由流水线写入，无需立即重写）。 */
    private final AtomicLong lastTickAt;
    private final AtomicReference<ScheduledExecutorService> ticker = new AtomicReference<ScheduledExecutorService>();

    private WorkerPhaseProgressBridge(ScanProgressReporter reporter, String engineLabel) {
        this.reporter = reporter;
        this.engineLabel = engineLabel;
        this.lastTickAt = new AtomicLong(startedAt);
    }

    /** 轮询型入口：由调用方在每轮 poll 时驱动 {@link #tick(String)}。 */
    public static WorkerPhaseProgressBridge start(ScanProgressReporter reporter, String engineLabel) {
        return new WorkerPhaseProgressBridge(reporter, engineLabel);
    }

    /** 阻塞 POST 型入口：内部 daemon ticker 周期 tick（reporter 为 null 时不启动线程）。 */
    public static WorkerPhaseProgressBridge startWithTicker(ScanProgressReporter reporter, String engineLabel) {
        WorkerPhaseProgressBridge bridge = start(reporter, engineLabel);
        if (reporter == null) {
            return bridge;
        }
        ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "worker-progress-" + engineLabel);
            t.setDaemon(true);
            return t;
        });
        bridge.ticker.set(executor);
        executor.scheduleWithFixedDelay(() -> bridge.tick("RUNNING"),
                MIN_TICK_INTERVAL_MS, MIN_TICK_INTERVAL_MS, TimeUnit.MILLISECONDS);
        return bridge;
    }

    /** 上报一次（worker 当前状态描述；节流兜底，密集调用安全）。 */
    public void tick(String stateDetail) {
        tick(stateDetail, System.currentTimeMillis());
    }

    void tick(String stateDetail, long nowMillis) {
        if (reporter == null) {
            return;
        }
        long last = lastTickAt.get();
        if (nowMillis - last < MIN_TICK_INTERVAL_MS
                || !lastTickAt.compareAndSet(last, nowMillis)) {
            return;
        }
        long elapsed = Math.max(0, nowMillis - startedAt);
        try {
            reporter.update(percentForElapsed(elapsed), ScanStage.SAST_SCAN,
                    engineLabel + " · " + (stateDetail == null ? "RUNNING" : stateDetail)
                            + " · 已 " + formatElapsed(elapsed) + "（按耗时估算）");
        } catch (Exception e) {
            // 进度上报绝不阻断扫描主流程
            log.debug("[WorkerProgress] tick 上报失败 engine={} reason={}", engineLabel, e.getMessage());
        }
    }

    /** 渐近估算：BASE→CAP 指数逼近，夹取 ≤CAP-1（永不让估算值抢占真实完成进度）。 */
    static int percentForElapsed(long elapsedMs) {
        double approach = 1.0 - Math.exp(-(double) Math.max(0, elapsedMs) / EXPECTED_DURATION_MS);
        int percent = BASE_PERCENT + (int) Math.floor((CAP_PERCENT - BASE_PERCENT) * approach);
        return Math.min(MAX_REPORT_PERCENT, percent);
    }

    private static String formatElapsed(long elapsedMs) {
        long seconds = elapsedMs / 1000L;
        if (seconds < 60) {
            return seconds + "s";
        }
        return seconds / 60 + "m" + seconds % 60 + "s";
    }

    @Override
    public void close() {
        ScheduledExecutorService executor = ticker.getAndSet(null);
        if (executor != null) {
            executor.shutdownNow();
        }
    }
}
