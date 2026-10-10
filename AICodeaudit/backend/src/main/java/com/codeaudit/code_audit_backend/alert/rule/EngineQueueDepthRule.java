package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertProperties;
import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.repository.EngineInstanceRepository;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ConcurrentMap;

/**
 * R2 引擎队列深度（方案 §4.2）：心跳 15s 粒度近似（决策 D1，精确实时端点归 P2-放量翻转）。
 * 每轮把 ONLINE 实例的 queueDepth 压入内存滑动窗口，窗口覆盖满 sustain 且全部样本
 * 超过 maxConcurrency×capacity% 才 breach；实例下线即清窗，10min 无样本丢弃。
 */
@Component
public class EngineQueueDepthRule {

    /** maxConcurrency 未上报时的假设容量（§6.4 的 64 槽 → 阈值 48）。 */
    private static final int DEFAULT_CAPACITY = 64;
    /** 样本保留时长在 sustain 之上的余量。 */
    private static final Duration WINDOW_BUFFER = Duration.ofSeconds(60);

    private final EngineInstanceRepository instanceRepository;
    private final AlertProperties properties;
    private final Clock clock;

    private final ConcurrentMap<String, ConcurrentLinkedDeque<QueueSample>> windows =
            new ConcurrentHashMap<String, ConcurrentLinkedDeque<QueueSample>>();

    @org.springframework.beans.factory.annotation.Autowired
    public EngineQueueDepthRule(EngineInstanceRepository instanceRepository,
                                AlertProperties properties) {
        this(instanceRepository, properties, Clock.systemUTC());
    }

    public EngineQueueDepthRule(EngineInstanceRepository instanceRepository,
                                AlertProperties properties,
                                Clock clock) {
        this.instanceRepository = instanceRepository;
        this.properties = properties;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    public List<AlertSignal> collect() {
        AlertProperties.EngineLoad config = properties.getEngineLoad();
        Instant now = clock.instant();
        List<EngineInstance> online = instanceRepository.findByStatus(EngineInstance.STATUS_ONLINE);
        Set<String> onlineKeys = new HashSet<String>();
        List<AlertSignal> signals = new ArrayList<AlertSignal>();
        for (EngineInstance instance : online) {
            String dedupKey = dedupKey(instance);
            onlineKeys.add(dedupKey);
            int threshold = thresholdFor(instance.getMaxConcurrency(), config.getCapacityPercent());
            ConcurrentLinkedDeque<QueueSample> window = windows.get(dedupKey);
            if (window == null) {
                window = new ConcurrentLinkedDeque<QueueSample>();
                windows.put(dedupKey, window);
            }
            window.addLast(new QueueSample(now, depthOf(instance), threshold));
            evictOld(window, config, now);

            AlertSignal signal = new AlertSignal(AlertRecord.RULE_ENGINE_QUEUE_DEPTH, dedupKey,
                    isSustained(window, config, now), AlertRecord.SEVERITY_WARNING)
                    .dimension("engineCode", instance.getEngineCode())
                    .dimension("instanceKey", instance.getInstanceKey())
                    .metric("name", "queueDepth")
                    .metric("value", Integer.valueOf(currentDepth(window)))
                    .metric("threshold", Integer.valueOf(threshold));
            QueueSample oldest = window.peekFirst();
            if (oldest != null) {
                long sustainedSeconds = Math.max(0, Duration.between(oldest.timestamp, now).getSeconds());
                signal.metric("sustainedMinutes", Long.valueOf(sustainedSeconds / 60));
            }
            if (signal.isBreach()) {
                signal.summary(String.format("引擎 %s 实例 %s 队列深度 %d 持续 %d 分钟，超过容量阈值 %d",
                        instance.getEngineCode(), instance.getInstanceKey(), currentDepth(window),
                        config.getSustainMinutes(), threshold));
            }
            signals.add(signal);
        }
        // 实例下线/心跳断流：清窗（维度从信号中消失，由状态机的消失机制触发恢复）。
        windows.keySet().retainAll(onlineKeys);
        return signals;
    }

    private void evictOld(ConcurrentLinkedDeque<QueueSample> window, AlertProperties.EngineLoad config, Instant now) {
        Instant keepFrom = now.minus(Duration.ofMinutes(config.getSustainMinutes())).minus(WINDOW_BUFFER);
        while (window.peekFirst() != null && window.peekFirst().timestamp.isBefore(keepFrom)) {
            window.pollFirst();
        }
        int maxSamples = Math.max(1, config.getMaxSamplesPerInstance());
        while (window.size() > maxSamples) {
            window.pollFirst();
        }
    }

    /** 窗口已覆盖 sustain 且窗口内全部样本均超阈值。 */
    private boolean isSustained(ConcurrentLinkedDeque<QueueSample> window,
                                AlertProperties.EngineLoad config, Instant now) {
        QueueSample oldest = window.peekFirst();
        if (oldest == null) {
            return false;
        }
        boolean covered = !Duration.between(oldest.timestamp, now).minus(
                Duration.ofMinutes(config.getSustainMinutes())).isNegative();
        if (!covered) {
            return false;
        }
        for (QueueSample sample : window) {
            if (sample.queueDepth <= sample.threshold) {
                return false;
            }
        }
        return true;
    }

    private int currentDepth(ConcurrentLinkedDeque<QueueSample> window) {
        QueueSample last = window.peekLast();
        return last != null ? last.queueDepth : 0;
    }

    private int depthOf(EngineInstance instance) {
        Integer depth = instance.getQueueDepth();
        return depth != null ? depth : 0;
    }

    private int thresholdFor(Integer maxConcurrency, int capacityPercent) {
        int capacity = maxConcurrency != null && maxConcurrency > 0 ? maxConcurrency : DEFAULT_CAPACITY;
        double percent = Math.max(1, capacityPercent);
        return Math.max(1, (int) Math.ceil(capacity * percent / 100.0));
    }

    private String dedupKey(EngineInstance instance) {
        return AlertRecord.RULE_ENGINE_QUEUE_DEPTH + ":" + instance.getEngineCode() + ":" + instance.getInstanceKey();
    }

    /** 窗口可观测性（单测与排障用）。 */
    Map<String, ? extends List<QueueSample>> snapshotWindows() {
        Map<String, List<QueueSample>> copy = new java.util.LinkedHashMap<String, List<QueueSample>>();
        for (Map.Entry<String, ConcurrentLinkedDeque<QueueSample>> entry : windows.entrySet()) {
            copy.put(entry.getKey(), new ArrayList<QueueSample>(entry.getValue()));
        }
        return copy;
    }

    static final class QueueSample {
        final Instant timestamp;
        final int queueDepth;
        final int threshold;

        QueueSample(Instant timestamp, int queueDepth, int threshold) {
            this.timestamp = timestamp;
            this.queueDepth = queueDepth;
            this.threshold = threshold;
        }
    }
}
