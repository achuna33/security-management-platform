package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertProperties;
import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.repository.EngineInstanceRepository;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

/**
 * R3 引擎离线（方案 §4.3，微服务方案 §5.5「任一服务 down」）：心跳超时判死
 * （HEARTBEAT_TIMEOUT）即 critical 告警，持续 firing 直到实例恢复 ONLINE；
 * GRACEFUL_SHUTDOWN 属正常发布下线，记 info 不外发。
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
            if (!timeoutOffline) {
                AlertSignal signal = new AlertSignal(AlertRecord.RULE_ENGINE_OFFLINE,
                        dedupKey(instance), false, AlertRecord.SEVERITY_CRITICAL)
                        .dimension("engineCode", instance.getEngineCode())
                        .dimension("instanceKey", instance.getInstanceKey());
                // 优雅下线保持维度在批内（normal），不产生告警。
                if (gracefulShutdown) {
                    signal.metric("name", "engineStatus")
                            .metric("offlineReason", EngineInstance.REASON_SHUTDOWN);
                }
                signals.add(signal);
                continue;
            }
            signals.add(new AlertSignal(AlertRecord.RULE_ENGINE_OFFLINE, dedupKey(instance), true,
                    AlertRecord.SEVERITY_CRITICAL)
                    .dimension("engineCode", instance.getEngineCode())
                    .dimension("instanceKey", instance.getInstanceKey())
                    .metric("name", "engineStatus")
                    .metric("value", Integer.valueOf(0))
                    .metric("offlineReason", EngineInstance.REASON_TIMEOUT)
                    .metric("lastHeartbeatAt", instance.getLastHeartbeatAt() == null
                            ? null : instance.getLastHeartbeatAt().toString())
                    .summary(String.format("引擎 %s 实例 %s 心跳超时离线（HEARTBEAT_TIMEOUT）",
                            instance.getEngineCode(), instance.getInstanceKey())));
        }
        return signals;
    }

    private String dedupKey(EngineInstance instance) {
        return AlertRecord.RULE_ENGINE_OFFLINE + ":" + instance.getEngineCode() + ":" + instance.getInstanceKey();
    }
}
