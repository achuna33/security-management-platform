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
import java.util.List;

/**
 * R3 引擎离线（方案 §4.3，微服务方案 §5.5「任一服务 down」）：心跳超时判死
 * （HEARTBEAT_TIMEOUT）即 critical 告警，持续 firing 直到实例恢复 ONLINE；
 * GRACEFUL_SHUTDOWN 属正常发布下线，记 info 不外发。
 * <p>TODO-241（运维验收 OPS-04 / OPS-07）：
 * <ul>
 *   <li>抖动抑制：心跳超时离线需持续 ≥ {@code minOfflineSeconds} 才告警。注册表 45 秒无心跳即标离线，
 *       心跳抖动会在几十秒内恢复，此前每次都产生一条「严重」告警再自动恢复，把告警可信度耗光。</li>
 *   <li>优雅下线宽限：下线后超过 {@code shutdownGraceMinutes} 仍未恢复，按离线告警
 *       （容器停了忘记拉起，此前永远不会有人知道）。</li>
 * </ul>
 * 两项都可通过配置关闭（置 0），恢复原行为。
 */
@Component
public class EngineOfflineRule {

    private final EngineInstanceRepository instanceRepository;
    private final AlertProperties properties;
    private final Clock clock;

    @org.springframework.beans.factory.annotation.Autowired
    public EngineOfflineRule(EngineInstanceRepository instanceRepository, AlertProperties properties) {
        this(instanceRepository, properties, Clock.systemUTC());
    }

    public EngineOfflineRule(EngineInstanceRepository instanceRepository,
                             AlertProperties properties,
                             Clock clock) {
        this.instanceRepository = instanceRepository;
        this.properties = properties;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    public List<AlertSignal> collect() {
        List<EngineInstance> all = instanceRepository.findAll();
        List<AlertSignal> signals = new ArrayList<AlertSignal>();
        for (EngineInstance instance : all) {
            boolean timeoutOffline = EngineInstance.STATUS_OFFLINE.equals(instance.getStatus())
                    && EngineInstance.REASON_TIMEOUT.equals(instance.getOfflineReason());
            boolean gracefulShutdown = EngineInstance.STATUS_OFFLINE.equals(instance.getStatus())
                    && EngineInstance.REASON_SHUTDOWN.equals(instance.getOfflineReason());
            long offlineSeconds = secondsSince(instance);
            if (timeoutOffline && !withinFlapWindow(offlineSeconds)) {
                signals.add(offlineSignal(instance, EngineInstance.REASON_TIMEOUT, offlineSeconds,
                        String.format("引擎 %s 实例 %s 心跳超时离线（HEARTBEAT_TIMEOUT），已离线 %d 秒",
                                instance.getEngineCode(), instance.getInstanceKey(), offlineSeconds)));
                continue;
            }
            if (gracefulShutdown && shutdownOverdue(offlineSeconds)) {
                signals.add(offlineSignal(instance, EngineInstance.REASON_SHUTDOWN, offlineSeconds,
                        String.format("引擎 %s 实例 %s 已优雅下线 %d 秒仍未恢复（超过宽限 %d 分钟）",
                                instance.getEngineCode(), instance.getInstanceKey(), offlineSeconds,
                                properties.getEngineOffline().getShutdownGraceMinutes())));
                continue;
            }
            // 其余情况（在线、抖动窗口内的心跳超时、宽限期内的优雅下线）都按 normal 上报：保持维度在批内，不告警。
            AlertSignal normal = new AlertSignal(AlertRecord.RULE_ENGINE_OFFLINE,
                    dedupKey(instance), false, AlertRecord.SEVERITY_CRITICAL)
                    .dimension("engineCode", instance.getEngineCode())
                    .dimension("instanceKey", instance.getInstanceKey())
                    .metric("name", "engineStatus");
            if (timeoutOffline || gracefulShutdown) {
                normal.metric("offlineReason", timeoutOffline
                        ? EngineInstance.REASON_TIMEOUT : EngineInstance.REASON_SHUTDOWN);
                normal.metric("offlineSeconds", Long.valueOf(offlineSeconds));
            }
            signals.add(normal);
        }
        return signals;
    }

    private AlertSignal offlineSignal(EngineInstance instance, String reason, long offlineSeconds,
                                      String summary) {
        AlertSignal signal = new AlertSignal(AlertRecord.RULE_ENGINE_OFFLINE, dedupKey(instance), true,
                AlertRecord.SEVERITY_CRITICAL)
                .dimension("engineCode", instance.getEngineCode())
                .dimension("instanceKey", instance.getInstanceKey())
                .metric("name", "engineStatus")
                .metric("value", Integer.valueOf(0))
                .metric("offlineReason", reason)
                .metric("offlineSeconds", Long.valueOf(offlineSeconds))
                .metric("lastHeartbeatAt", instance.getLastHeartbeatAt() == null
                        ? null : instance.getLastHeartbeatAt().toString())
                .summary(summary);
        return signal;
    }

    /** 离线时长：优先取注册表记录的离线时刻，其次最后一次心跳。 */
    private long secondsSince(EngineInstance instance) {
        Instant since = instance.getLastOfflineAt() != null ? instance.getLastOfflineAt() : instance.getLastHeartbeatAt();
        return since == null ? Long.MAX_VALUE : Math.max(0, Duration.between(since, clock.instant()).getSeconds());
    }

    private boolean withinFlapWindow(long offlineSeconds) {
        int min = properties.getEngineOffline().getMinOfflineSeconds();
        return min > 0 && offlineSeconds < min;
    }

    private boolean shutdownOverdue(long offlineSeconds) {
        int grace = properties.getEngineOffline().getShutdownGraceMinutes();
        return grace > 0 && offlineSeconds >= grace * 60L;
    }

    private String dedupKey(EngineInstance instance) {
        return AlertRecord.RULE_ENGINE_OFFLINE + ":" + instance.getEngineCode() + ":" + instance.getInstanceKey();
    }
}
