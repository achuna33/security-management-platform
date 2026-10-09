package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;

/**
 * AI 批量审计环境自适应并发控制器（AIMD + 延迟感知探测）：
 * <ul>
 *   <li>硬信号（立即降档）：LLM 429 限流 → 乘性减半；CPU/堆过水位 → 减 1。</li>
 *   <li>软信号（延迟感知，防模型服务「软限速」——响应变慢但不报 429）：
 *       加性探测 +1 后在同一时间窗内对比吞吐增益与单漏洞耗时 EMA，
 *       吞吐无增益或延迟明显恶化 → 回退到探测前档位并进入冷却期；
 *       探测成功保留档位，可继续向更高档探测（类似 TCP 拥塞避免的加性探测）。</li>
 *   <li>载体：全局唯一 {@link ResizableSemaphore}，重叠批次共享同一并发预算；
 *       缩容不中断在途任务，仅阻塞新获取直至回落到目标值。</li>
 * </ul>
 * 参照扫描引擎侧 {@code AuditTaskProcessor.adjustConcurrency()} 的 AIMD 先例；
 * 空闲（无活跃批次）时不做任何调整。
 */
@Component
@Slf4j
public class AiAuditConcurrencyGovernor implements SkillEngineInvoker.RateLimitSignalListener {

    @Value("${ai.audit.adaptive.enabled:true}")
    private boolean adaptiveEnabled;

    @Value("${ai.audit.adaptive.min-concurrency:2}")
    private int minConcurrency;

    @Value("${ai.audit.adaptive.max-concurrency:8}")
    private int maxConcurrency;

    /** 初始并发：未配置时回落静态默认 ai.audit.llm-concurrency。 */
    @Value("${ai.audit.adaptive.initial-concurrency:${ai.audit.llm-concurrency:4}}")
    private int initialConcurrency;

    @Value("${ai.audit.adaptive.cpu-high-watermark:0.85}")
    private double cpuHighWatermark;

    @Value("${ai.audit.adaptive.cpu-low-watermark:0.70}")
    private double cpuLowWatermark;

    @Value("${ai.audit.adaptive.heap-high-watermark:0.85}")
    private double heapHighWatermark;

    /** 连续健康评估次数达到该值才尝试加档（防 CPU 抖动导致频繁扩张）。 */
    @Value("${ai.audit.adaptive.healthy-streak-to-grow:2}")
    private int healthyStreakToGrow;

    /** 延迟感知探测开关：关闭后退回「健康即盲加」的纯 AIMD。 */
    @Value("${ai.audit.adaptive.latency-aware-enabled:true}")
    private boolean latencyAwareEnabled;

    /** 探测档位至少积累的完成样本数（不足则等到 max-wait 强制评估）。 */
    @Value("${ai.audit.adaptive.probe-min-samples:3}")
    private int probeMinSamples;

    /** 探测最长等待（毫秒）：样本不足也强制评估（0 样本按失败回退）。 */
    @Value("${ai.audit.adaptive.probe-max-wait-ms:180000}")
    private long probeMaxWaitMs;

    /** 吞吐增益阈值（0.08=至少提升 8% 才保留探测档位）。 */
    @Value("${ai.audit.adaptive.probe-throughput-gain:0.08}")
    private double probeThroughputGain;

    /** 延迟容忍度（0.4=单漏洞耗时 EMA 允许上浮 40%，超过判为模型服务劣化）。 */
    @Value("${ai.audit.adaptive.probe-latency-tolerance:0.4}")
    private double probeLatencyTolerance;

    /** 探测失败后的冷却时长（毫秒）：期间不再加档，防止在过载边缘反复试探。 */
    @Value("${ai.audit.adaptive.probe-cooldown-ms:300000}")
    private long probeCooldownMs;

    private final AiAuditLogService aiAuditLogService;

    private final AtomicInteger activeBatchCount = new AtomicInteger(0);
    private final AtomicInteger currentConcurrency = new AtomicInteger(0);
    private final AtomicInteger healthyStreak = new AtomicInteger(0);
    private final AtomicInteger rateLimitSignals = new AtomicInteger(0);
    private final AtomicInteger completionsTotal = new AtomicInteger(0);

    private final Object lock = new Object();
    private final ResizableSemaphore permits = new ResizableSemaphore(1);
    /** 信号量总容量（lock 内维护）：availablePermits 含在途占用，不能当作容量做扩缩差值，否则许可泄漏。 */
    private int totalPermits = 1;

    /** 最近完成样本（时间戳+耗时），供吞吐窗口统计与延迟 EMA（lock 内访问）。 */
    private final Deque<long[]> recentCompletions = new ArrayDeque<>();
    private static final int RECENT_COMPLETIONS_LIMIT = 64;
    /** 当前档位的单漏洞耗时 EMA（毫秒），换档重置（lock 内访问）。 */
    private Double latencyEmaMs;

    /** 进行中的加档探测（lock 内访问；null=无）。 */
    private Probe activeProbe;
    /** 探测冷却截止时间戳（毫秒，clock 口径）。 */
    private long probeCooldownUntil;
    /** 测试可注入时钟。 */
    private final LongSupplier clock;

    /** 最近一次批次的归属（并发调整日志挂到该项目会话下，项目审计日志页可见）。 */
    private Long lastBatchProjectId;
    private String lastBatchSessionId;

    private final MemoryMXBean memoryBean = ManagementFactory.getMemoryMXBean();
    private com.sun.management.OperatingSystemMXBean osBean;

    private volatile String lastAdjustReason = "init";

    @Autowired
    public AiAuditConcurrencyGovernor(AiAuditLogService aiAuditLogService) {
        this(aiAuditLogService, System::currentTimeMillis);
    }

    /** 测试直构（绕过 Spring 容器；aiAuditLogService 可为 null，调整日志静默跳过）。 */
    AiAuditConcurrencyGovernor(AiAuditLogService aiAuditLogService, LongSupplier clock) {
        this.aiAuditLogService = aiAuditLogService;
        this.clock = clock;
    }

    @PostConstruct
    void normalizeBounds() {
        maxConcurrency = Math.max(2, maxConcurrency);
        minConcurrency = Math.max(1, Math.min(minConcurrency, maxConcurrency));
        if (initialConcurrency <= 0) {
            initialConcurrency = minConcurrency;
        }
        initialConcurrency = Math.max(minConcurrency, Math.min(initialConcurrency, maxConcurrency));
        try {
            osBean = (com.sun.management.OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
        } catch (Exception e) {
            osBean = null;
        }
    }

    /** 测试配置注入（normalizeBounds 收尾）。 */
    void configureForTest(boolean adaptiveEnabled, int minConcurrency, int maxConcurrency,
                          int initialConcurrency, double cpuHighWatermark, double cpuLowWatermark,
                          double heapHighWatermark, int healthyStreakToGrow,
                          boolean latencyAwareEnabled, int probeMinSamples, long probeMaxWaitMs,
                          double probeThroughputGain, double probeLatencyTolerance, long probeCooldownMs) {
        this.adaptiveEnabled = adaptiveEnabled;
        this.minConcurrency = minConcurrency;
        this.maxConcurrency = maxConcurrency;
        this.initialConcurrency = initialConcurrency;
        this.cpuHighWatermark = cpuHighWatermark;
        this.cpuLowWatermark = cpuLowWatermark;
        this.heapHighWatermark = heapHighWatermark;
        this.healthyStreakToGrow = healthyStreakToGrow;
        this.latencyAwareEnabled = latencyAwareEnabled;
        this.probeMinSamples = probeMinSamples;
        this.probeMaxWaitMs = probeMaxWaitMs;
        this.probeThroughputGain = probeThroughputGain;
        this.probeLatencyTolerance = probeLatencyTolerance;
        this.probeCooldownMs = probeCooldownMs;
        normalizeBounds();
    }

    /**
     * 批次开始：引用计数；首个批次把许可重置为初始并发。
     * requestedInitial 为调用方显式传入的「初始并发提示」（0=用配置默认），仅作为起点、仍受 [min,max] 约束。
     */
    public Semaphore onBatchStart(Long projectId, String sessionId, int requestedInitial) {
        synchronized (lock) {
            activeBatchCount.incrementAndGet();
            lastBatchProjectId = projectId;
            lastBatchSessionId = sessionId;
            if (activeBatchCount.get() == 1) {
                int initial = requestedInitial > 0
                        ? Math.max(minConcurrency, Math.min(requestedInitial, maxConcurrency))
                        : initialConcurrency;
                resetPermitsLocked(initial);
                currentConcurrency.set(initial);
                healthyStreak.set(0);
                rateLimitSignals.set(0);
                recentCompletions.clear();
                latencyEmaMs = null;
                activeProbe = null;
                probeCooldownUntil = 0L;
                lastAdjustReason = "batch_start";
                log.info("AI 审计自适应并发批次启动 projectId={} initial={}/[{}..{}] latencyAware={}",
                        projectId, initial, minConcurrency, maxConcurrency, latencyAwareEnabled);
            }
            return permits;
        }
    }

    /** 批次结束：引用计数归零后停止调整（许可保持现值，供下个批次重置）。 */
    public void onBatchEnd() {
        synchronized (lock) {
            activeBatchCount.decrementAndGet();
        }
    }

    /** SkillEngineInvoker 限流退避/终态 429 信号：立即触发一次乘性减（不等下个评估周期）。 */
    @Override
    public void onRateLimitRetry(String error) {
        rateLimitSignals.incrementAndGet();
        if (adaptiveEnabled && activeBatchCount.get() > 0) {
            adjustOnce("rate_limit");
        }
    }

    /**
     * 单漏洞审计完成样本（成功口径）：驱动延迟 EMA 与探测评估。
     * 失败/跳过不喂（失败走 429/错误路径，重试退避会污染耗时口径）。
     */
    public void onDefectComplete(long durationMs) {
        if (!adaptiveEnabled) {
            return;
        }
        synchronized (lock) {
            if (activeBatchCount.get() == 0) {
                return;
            }
            long now = clock.getAsLong();
            recentCompletions.addLast(new long[]{now, Math.max(0L, durationMs)});
            while (recentCompletions.size() > RECENT_COMPLETIONS_LIMIT) {
                recentCompletions.removeFirst();
            }
            completionsTotal.incrementAndGet();
            if (activeProbe == null) {
                latencyEmaMs = ema(latencyEmaMs, durationMs);
                return;
            }
            activeProbe.samples++;
            activeProbe.emaNewMs = ema(activeProbe.emaNewMs, durationMs);
            if (activeProbe.samples >= probeMinSamples) {
                evaluateProbeLocked("samples");
            }
        }
    }

    /** 周期评估（仅活跃批次时生效）。 */
    @Scheduled(fixedDelayString = "${ai.audit.adaptive.eval-interval-ms:15000}")
    public void evaluate() {
        if (adaptiveEnabled && activeBatchCount.get() > 0) {
            adjustOnce("scheduled");
        }
    }

    public int currentConcurrency() {
        return currentConcurrency.get();
    }

    public int maxConcurrency() {
        return maxConcurrency;
    }

    public boolean isAdaptiveEnabled() {
        return adaptiveEnabled;
    }

    public Map<String, Object> snapshot() {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        synchronized (lock) {
            snapshot.put("adaptiveEnabled", adaptiveEnabled);
            snapshot.put("latencyAwareEnabled", latencyAwareEnabled);
            snapshot.put("currentConcurrency", currentConcurrency.get());
            snapshot.put("minConcurrency", minConcurrency);
            snapshot.put("maxConcurrency", maxConcurrency);
            snapshot.put("initialConcurrency", initialConcurrency);
            snapshot.put("activeBatchCount", activeBatchCount.get());
            snapshot.put("pendingRateLimitSignals", rateLimitSignals.get());
            snapshot.put("availablePermits", permits.availablePermits());
            snapshot.put("lastAdjustReason", lastAdjustReason);
            snapshot.put("latencyEmaMs", latencyEmaMs);
            snapshot.put("completionsTotal", completionsTotal.get());
            snapshot.put("throughputPerMin", Math.round(throughputPerMinLocked(clock.getAsLong()) * 100.0) / 100.0);
            Map<String, Object> probe = new LinkedHashMap<>();
            probe.put("active", activeProbe != null);
            if (activeProbe != null) {
                probe.put("fromLevel", activeProbe.fromLevel);
                probe.put("samples", activeProbe.samples);
                probe.put("emaNewMs", activeProbe.emaNewMs);
            }
            probe.put("cooldownActive", clock.getAsLong() < probeCooldownUntil);
            snapshot.put("probe", probe);
        }
        return snapshot;
    }

    /** 单次调整决策（synchronized 内执行；测试可直调）。 */
    void adjustOnce(String trigger) {
        EnvSample sample = sampleEnvironment();
        synchronized (lock) {
            if (activeBatchCount.get() == 0) {
                return;
            }
            // 探测超时兜底：样本不足也强制评估（0 样本按失败回退）
            if (activeProbe != null && clock.getAsLong() - activeProbe.startedAt >= probeMaxWaitMs) {
                evaluateProbeLocked("timeout");
            }
            int current = currentConcurrency.get();
            int rateLimited = rateLimitSignals.getAndSet(0);
            int target = current;
            String reason = null;
            if (rateLimited > 0) {
                // 乘性减：减半，下限 min；同时取消探测并冷却（账号已饱和，不宜立即再试探）
                target = Math.max(minConcurrency, current / 2);
                reason = "RATE_LIMIT";
                cancelProbeLocked(true);
            } else if (sample.cpuLoad >= cpuHighWatermark) {
                target = Math.max(minConcurrency, current - 1);
                reason = "CPU_HIGH";
                cancelProbeLocked(false);
            } else if (sample.heapUsedRatio >= heapHighWatermark) {
                target = Math.max(minConcurrency, current - 1);
                reason = "HEAP_HIGH";
                cancelProbeLocked(false);
            } else if (sample.cpuLoad <= cpuLowWatermark
                    && sample.heapUsedRatio < heapHighWatermark
                    && current < maxConcurrency) {
                if (healthyStreak.incrementAndGet() >= healthyStreakToGrow) {
                    healthyStreak.set(0);
                    Integer grown = tryGrowLocked(current);
                    if (grown != null) {
                        target = grown;
                        reason = latencyAwareEnabled && activeProbe != null ? "PROBE_GROW" : "HEALTHY_GROW";
                    }
                    // grown==null：冷却中/探测中/无样本，本周期不加了（连击已清零，下周期重新累计）
                }
            } else {
                healthyStreak.set(0);
            }
            if (reason == null || target == current) {
                return;
            }
            healthyStreak.set(0);
            resetPermitsLocked(target);
            currentConcurrency.set(target);
            lastAdjustReason = reason;
            log.info("AI 审计并发自适应调整 {}→{} reason={} trigger={} cpu={} heap={} rateLimitSignals={}",
                    current, target, reason, trigger,
                    String.format("%.2f", sample.cpuLoad), String.format("%.2f", sample.heapUsedRatio),
                    rateLimited);
            recordAdjustment(current, target, reason, sample, rateLimited);
        }
    }

    /**
     * 健康条件下的加档决策（lock 内）：
     * 延迟感知关闭 → 直接 +1；开启 → 冷却期/探测中不加，无完成样本不盲加，否则开探测 +1。
     *
     * @return 新档位；null=本次不加
     */
    private Integer tryGrowLocked(int current) {
        if (!latencyAwareEnabled) {
            return current + 1;
        }
        long now = clock.getAsLong();
        if (activeProbe != null || now < probeCooldownUntil) {
            return null;
        }
        if (recentCompletions.isEmpty()) {
            return null;
        }
        activeProbe = new Probe(current, now, latencyEmaMs);
        return current + 1;
    }

    /** 探测评估（lock 内）：吞吐无增益或延迟超容忍 → 回退；否则保留档位。 */
    private void evaluateProbeLocked(String cause) {
        Probe probe = activeProbe;
        if (probe == null) {
            return;
        }
        long now = clock.getAsLong();
        long windowMs = Math.max(1L, now - probe.startedAt);
        double thrAfter = countCompletionsWithinLocked(probe.startedAt, now) * 60000.0 / windowMs;
        double thrBefore = countCompletionsWithinLocked(probe.startedAt - windowMs, probe.startedAt) * 60000.0 / windowMs;
        boolean latencyBad = probe.emaBefore != null && probe.emaNewMs != null
                && probe.emaNewMs > probe.emaBefore * (1.0 + probeLatencyTolerance);
        boolean throughputBad = probe.samples == 0
                || (thrBefore > 0 && thrAfter < thrBefore * (1.0 + probeThroughputGain));
        boolean keep = !latencyBad && !throughputBad;
        activeProbe = null;
        if (keep) {
            latencyEmaMs = probe.emaNewMs != null ? probe.emaNewMs : latencyEmaMs;
            lastAdjustReason = "PROBE_KEEP";
            log.info("AI 审计并发探测保留 {} cause={} thrBefore={}/min thrAfter={}/min emaBefore={} emaNew={} samples={}",
                    currentConcurrency.get(), cause,
                    String.format("%.1f", thrBefore), String.format("%.1f", thrAfter),
                    probe.emaBefore == null ? "-" : Math.round(probe.emaBefore),
                    probe.emaNewMs == null ? "-" : Math.round(probe.emaNewMs), probe.samples);
            return;
        }
        // 回退到探测前档位并冷却
        int from = probe.fromLevel;
        int current = currentConcurrency.get();
        if (current > from) {
            resetPermitsLocked(from);
            currentConcurrency.set(from);
        }
        latencyEmaMs = probe.emaBefore;
        probeCooldownUntil = now + probeCooldownMs;
        lastAdjustReason = "PROBE_REVERT";
        log.info("AI 审计并发探测回退 {}→{} cause={} thrBefore={}/min thrAfter={}/min emaBefore={} emaNew={} samples={} 冷却{}ms",
                current, from, cause,
                String.format("%.1f", thrBefore), String.format("%.1f", thrAfter),
                probe.emaBefore == null ? "-" : Math.round(probe.emaBefore),
                probe.emaNewMs == null ? "-" : Math.round(probe.emaNewMs),
                probe.samples, probeCooldownMs);
        recordAdjustment(current, from, "PROBE_REVERT", sampleEnvironment(), 0);
    }

    /** 降档路径取消在途探测（lock 内）；rateLimited=true 时一并进入冷却。 */
    private void cancelProbeLocked(boolean withCooldown) {
        if (activeProbe != null) {
            activeProbe = null;
        }
        if (withCooldown) {
            probeCooldownUntil = clock.getAsLong() + probeCooldownMs;
        }
    }

    private int countCompletionsWithinLocked(long fromMs, long toMs) {
        int count = 0;
        for (long[] c : recentCompletions) {
            if (c[0] > fromMs && c[0] <= toMs) {
                count++;
            }
        }
        return count;
    }

    private double throughputPerMinLocked(long now) {
        long windowMs = 300000L;
        return countCompletionsWithinLocked(now - windowMs, now) * 60000.0 / windowMs;
    }

    private static Double ema(Double current, double sample) {
        return current == null ? sample : current * 0.7 + sample * 0.3;
    }

    /** 环境信号采样（protected：单测覆写为固定样本）。 */
    protected EnvSample sampleEnvironment() {
        double cpu = 0.0;
        if (osBean != null) {
            double process = clamp01(osBean.getProcessCpuLoad());
            double system = clamp01(osBean.getSystemCpuLoad());
            cpu = Math.max(process, system);
        }
        MemoryUsage heap = memoryBean.getHeapMemoryUsage();
        double heapRatio = heap.getMax() > 0 ? clamp01((double) heap.getUsed() / heap.getMax()) : 0.0;
        return new EnvSample(cpu, heapRatio);
    }

    private void resetPermitsLocked(int target) {
        int delta = target - totalPermits;
        if (delta > 0) {
            permits.release(delta);
        } else if (delta < 0) {
            permits.shrink(-delta);
        }
        totalPermits = target;
    }

    private void recordAdjustment(int from, int to, String reason, EnvSample sample, int rateLimited) {
        if (aiAuditLogService == null) {
            return;
        }
        try {
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.CONCURRENCY_ADJUSTED, AiAuditLogEventType.STATUS_SUCCESS)
                    .projectId(lastBatchProjectId)
                    .sessionId(lastBatchSessionId)
                    .scene("defect_audit")
                    .detail("from", from)
                    .detail("to", to)
                    .detail("reason", reason)
                    .detail("cpuLoad", String.format("%.3f", sample.cpuLoad))
                    .detail("heapUsedRatio", String.format("%.3f", sample.heapUsedRatio))
                    .detail("rateLimitSignals", rateLimited));
        } catch (Exception e) {
            log.warn("CONCURRENCY_ADJUSTED 事件记录失败：{}", e.getMessage());
        }
    }

    private static double clamp01(double v) {
        return v < 0 ? 0.0 : Math.min(1.0, v);
    }

    /** 环境信号样本。 */
    static final class EnvSample {
        final double cpuLoad;
        final double heapUsedRatio;

        EnvSample(double cpuLoad, double heapUsedRatio) {
            this.cpuLoad = cpuLoad;
            this.heapUsedRatio = heapUsedRatio;
        }
    }

    /** 进行中的加档探测。 */
    static final class Probe {
        final int fromLevel;
        final long startedAt;
        final Double emaBefore;
        int samples;
        Double emaNewMs;

        Probe(int fromLevel, long startedAt, Double emaBefore) {
            this.fromLevel = fromLevel;
            this.startedAt = startedAt;
            this.emaBefore = emaBefore;
        }
    }

    /** 可扩缩许可的信号量：扩容 release，缩容 reducePermits（在途许可自然回落，不中断任务）。 */
    static final class ResizableSemaphore extends Semaphore {
        private static final long serialVersionUID = 1L;

        ResizableSemaphore(int permits) {
            super(permits);
        }

        void shrink(int reduction) {
            if (reduction > 0) {
                reducePermits(reduction);
            }
        }
    }
}
