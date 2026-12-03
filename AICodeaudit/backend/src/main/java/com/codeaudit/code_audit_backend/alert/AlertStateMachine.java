package com.codeaudit.code_audit_backend.alert;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AlertRecordRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import java.time.Duration;
import java.time.Instant;
import java.time.Clock;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 告警状态机（方案 §4.4）：WATCHING →（连续 N 轮超标）→ FIRING →（cooldown 到期仍超标则重发）
 * →（连续 2 轮正常）→ RESOLVED。内存态 + alert_record 表持久化；
 * 启动时重载 firing 记录避免重启后重复首触通知。
 */
@Component
public class AlertStateMachine {

    private static final Logger log = LoggerFactory.getLogger(AlertStateMachine.class);

    /** 连续 N 轮正常才判定恢复。 */
    private static final int RESOLVE_ROUNDS = 2;

    private final AlertRecordRepository repository;
    private final AlertWebhookNotifier notifier;
    private final AlertProperties properties;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    private final Map<String, RuleState> states = new ConcurrentHashMap<String, RuleState>();

    @org.springframework.beans.factory.annotation.Autowired
    public AlertStateMachine(AlertRecordRepository repository,
                             AlertWebhookNotifier notifier,
                             AlertProperties properties,
                             ObjectMapper objectMapper) {
        this(repository, notifier, properties, objectMapper, Clock.systemUTC());
    }

    public AlertStateMachine(AlertRecordRepository repository,
                             AlertWebhookNotifier notifier,
                             AlertProperties properties,
                             ObjectMapper objectMapper,
                             Clock clock) {
        this.repository = repository;
        this.notifier = notifier;
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @PostConstruct
    public void reloadFiringRecords() {
        try {
            List<AlertRecord> firing = repository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_FIRING);
            for (AlertRecord record : firing) {
                RuleState state = new RuleState();
                state.firing = true;
                state.recordId = record.getId();
                // lastNotifiedAt 未知时以 firstTriggeredAt 兜底，避免重载后首轮重发被误标 repeat=false
                state.lastNotifiedAt = record.getLastNotifiedAt() != null
                        ? record.getLastNotifiedAt()
                        : record.getFirstTriggeredAt();
                states.put(record.getDedupKey(), state);
            }
            if (!firing.isEmpty()) {
                log.info("alert state machine reloaded {} firing record(s)", firing.size());
            }
        } catch (Exception e) {
            log.warn("alert firing records reload failed: {}", e.getMessage());
        }
    }

    /**
     * 提交某规则本轮全部维度的信号；该规则下此前活跃、但本轮未出现的维度视为消失（触发恢复）。
     * 只按本批 ruleKey 前缀过滤，避免误伤其他规则的活跃维度。
     */
    public void submitBatch(String ruleKey, List<AlertSignal> signals) {
        Set<String> seen = new HashSet<String>();
        for (AlertSignal signal : signals) {
            seen.add(signal.getDedupKey());
            try {
                handle(signal);
            } catch (Exception e) {
                log.warn("alert signal handling failed dedupKey={}: {}", signal.getDedupKey(), e.getMessage());
            }
        }
        String prefix = ruleKey + ":";
        for (String dedupKey : states.keySet()) {
            if (dedupKey.startsWith(prefix) && !seen.contains(dedupKey)) {
                try {
                    handleNormal(dedupKey, true);
                } catch (Exception e) {
                    log.warn("alert dimension disappearance handling failed dedupKey={}: {}", dedupKey, e.getMessage());
                }
            }
        }
    }

    private void handle(AlertSignal signal) {
        if (!signal.isBreach()) {
            handleNormal(signal.getDedupKey(), false);
            return;
        }
        RuleState state = states.computeIfAbsent(signal.getDedupKey(), k -> new RuleState());
        state.lastSignal = signal;
        state.consecutiveBreaches++;
        state.consecutiveNormals = 0;
        if (!state.firing) {
            if (state.consecutiveBreaches >= properties.debounceRoundsFor(signal.getRuleKey())) {
                fireNew(signal, state);
            }
            return;
        }
        refreshFiring(signal, state);
    }

    private void handleNormal(String dedupKey, boolean disappeared) {
        RuleState state = states.get(dedupKey);
        if (state == null) {
            return;
        }
        state.consecutiveBreaches = 0;
        if (!state.firing) {
            states.remove(dedupKey);
            return;
        }
        state.consecutiveNormals++;
        if (disappeared || state.consecutiveNormals >= RESOLVE_ROUNDS) {
            resolve(dedupKey, state);
        }
    }

    private void fireNew(AlertSignal signal, RuleState state) {
        Instant now = clock.instant();
        AlertRecord record = new AlertRecord();
        record.setRuleKey(signal.getRuleKey());
        record.setDedupKey(signal.getDedupKey());
        record.setSeverity(signal.getSeverity());
        record.setStatus(AlertRecord.STATUS_FIRING);
        record.setDimensionJson(toJson(signal.getDimension()));
        record.setMetricName(metricName(signal));
        record.setMetricValue(metricValue(signal));
        record.setThresholdValue(thresholdValue(signal));
        record.setWindowSummaryJson(toJson(signal.getWindowSummary()));
        record.setFirstTriggeredAt(now);
        record = repository.save(record);

        state.firing = true;
        state.recordId = record.getId();
        if (signal.isNotify()) {
            state.lastNotifiedAt = now;
            repository.updateLastNotifiedAt(record.getId(), now);
            notifier.notifyTriggered(record, signal, false);
        }
        log.info("alert fired rule={} dedupKey={} severity={}", signal.getRuleKey(), signal.getDedupKey(), signal.getSeverity());
    }

    private void refreshFiring(AlertSignal signal, RuleState state) {
        Instant now = clock.instant();
        repository.refreshMetricIfStillFiring(state.recordId, metricValue(signal), thresholdValue(signal),
                toJson(signal.getWindowSummary()), now);
        if (!signal.isNotify()) {
            return;
        }
        Duration cooldown = repeatCooldownFor(state);
        Instant lastNotified = state.lastNotifiedAt;
        if (lastNotified == null || !Duration.between(lastNotified, now).minus(cooldown).isNegative()) {
            AlertRecord snapshot = repository.findById(state.recordId).orElse(null);
            if (snapshot == null) {
                states.remove(signal.getDedupKey());
                return;
            }
            repository.updateLastNotifiedAt(state.recordId, now);
            state.lastNotifiedAt = now;
            notifier.notifyTriggered(snapshot, signal, lastNotified != null);
            state.repeatCount++;
        }
    }

    /**
     * 持续触发时的重复通知间隔（TODO-241 / OPS-06）：第 n 次重发 = cooldown × 2^(n-1)，
     * 封顶 {@code repeatBackoffMaxMultiplier} 倍；倍数为 1 即不退避。长期不恢复的告警
     *（如早已下线未清理的旧实例）不再每 30 分钟刷一次。
     */
    private Duration repeatCooldownFor(RuleState state) {
        Duration base = Duration.ofMinutes(Math.max(1, properties.getCooldownMinutes()));
        int cap = Math.max(1, properties.getRepeatBackoffMaxMultiplier());
        long multiplier = 1L;
        for (int i = 0; i < state.repeatCount && multiplier < cap; i++) {
            multiplier = Math.min(cap, multiplier * 2);
        }
        return base.multipliedBy(multiplier);
    }

    private void resolve(String dedupKey, RuleState state) {
        Instant now = clock.instant();
        int updated = repository.markResolvedIfStillFiring(state.recordId, now);
        states.remove(dedupKey);
        AlertSignal lastSignal = state.lastSignal;
        if (updated > 0 && lastSignal != null && lastSignal.isNotify()) {
            AlertRecord snapshot = repository.findById(state.recordId).orElse(null);
            if (snapshot != null) {
                notifier.notifyResolved(snapshot, lastSignal);
            }
        }
        if (updated > 0) {
            log.info("alert resolved dedupKey={}", dedupKey);
        }
    }

    private String metricName(AlertSignal signal) {
        Object name = signal.getMetric().get("name");
        return name != null ? String.valueOf(name) : null;
    }

    private Double metricValue(AlertSignal signal) {
        Object value = signal.getMetric().get("value");
        return value instanceof Number ? Double.valueOf(((Number) value).doubleValue()) : null;
    }

    private Double thresholdValue(AlertSignal signal) {
        Object value = signal.getMetric().get("threshold");
        return value instanceof Number ? Double.valueOf(((Number) value).doubleValue()) : null;
    }

    private String toJson(Map<String, Object> value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        try {
            String json = objectMapper.writeValueAsString(value);
            return json.length() <= 1024 ? json : json.substring(0, 1024);
        } catch (Exception e) {
            return null;
        }
    }

    private static class RuleState {
        int consecutiveBreaches;
        int consecutiveNormals;
        boolean firing;
        Long recordId;
        Instant lastNotifiedAt;
        AlertSignal lastSignal;
        /** 已发出的重发次数（仅内存态；重启后从 0 重新退避）：0 时下次重发间隔 = cooldown，之后逐次翻倍。 */
        int repeatCount;
    }
}
