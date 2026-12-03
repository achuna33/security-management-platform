package com.codeaudit.code_audit_backend.alert;

import com.codeaudit.code_audit_backend.alert.rule.CodeStoreImportFailedRule;
import com.codeaudit.code_audit_backend.alert.rule.EngineOfflineRule;
import com.codeaudit.code_audit_backend.alert.rule.EngineQueueDepthRule;
import com.codeaudit.code_audit_backend.alert.rule.FallbackRateRule;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AlertRecordRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * 告警评估调度（方案 §3）：照 EngineRegistrySweeper 模式——开关短路、吞异常保活。
 * 三规则各自独立间隔（R1 60s 降大表聚合频率，R2/R3 15s），过期记录每日清理。
 */
@Component
public class AlertScheduler {

    private static final Logger log = LoggerFactory.getLogger(AlertScheduler.class);

    private final AlertProperties properties;
    private final AlertStateMachine stateMachine;
    private final FallbackRateRule fallbackRateRule;
    private final EngineQueueDepthRule engineQueueDepthRule;
    private final EngineOfflineRule engineOfflineRule;
    private final CodeStoreImportFailedRule codestoreImportFailedRule;
    private final AlertRecordRepository recordRepository;
    private final Clock clock;

    @org.springframework.beans.factory.annotation.Autowired
    public AlertScheduler(AlertProperties properties,
                          AlertStateMachine stateMachine,
                          FallbackRateRule fallbackRateRule,
                          EngineQueueDepthRule engineQueueDepthRule,
                          EngineOfflineRule engineOfflineRule,
                          CodeStoreImportFailedRule codestoreImportFailedRule,
                          AlertRecordRepository recordRepository) {
        this(properties, stateMachine, fallbackRateRule, engineQueueDepthRule, engineOfflineRule,
                codestoreImportFailedRule, recordRepository, Clock.systemUTC());
    }

    public AlertScheduler(AlertProperties properties,
                          AlertStateMachine stateMachine,
                          FallbackRateRule fallbackRateRule,
                          EngineQueueDepthRule engineQueueDepthRule,
                          EngineOfflineRule engineOfflineRule,
                          CodeStoreImportFailedRule codestoreImportFailedRule,
                          AlertRecordRepository recordRepository,
                          Clock clock) {
        this.properties = properties;
        this.stateMachine = stateMachine;
        this.fallbackRateRule = fallbackRateRule;
        this.engineQueueDepthRule = engineQueueDepthRule;
        this.engineOfflineRule = engineOfflineRule;
        this.codestoreImportFailedRule = codestoreImportFailedRule;
        this.recordRepository = recordRepository;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @Scheduled(fixedDelayString = "${ops.alert.fallback-rate.evaluate-interval-ms:60000}")
    public void evaluateFallbackRate() {
        run(AlertRecord.RULE_FALLBACK_RATE, properties.getFallbackRate().isEnabled(),
                () -> stateMachine.submitBatch(AlertRecord.RULE_FALLBACK_RATE, fallbackRateRule.collect()));
    }

    @Scheduled(fixedDelayString = "${ops.alert.engine-load.evaluate-interval-ms:15000}")
    public void evaluateEngineLoad() {
        run(AlertRecord.RULE_ENGINE_QUEUE_DEPTH, properties.getEngineLoad().isEnabled(),
                () -> stateMachine.submitBatch(AlertRecord.RULE_ENGINE_QUEUE_DEPTH, engineQueueDepthRule.collect()));
    }

    @Scheduled(fixedDelayString = "${ops.alert.engine-offline.evaluate-interval-ms:15000}")
    public void evaluateEngineOffline() {
        run(AlertRecord.RULE_ENGINE_OFFLINE, properties.getEngineOffline().isEnabled(),
                () -> stateMachine.submitBatch(AlertRecord.RULE_ENGINE_OFFLINE, engineOfflineRule.collect()));
    }

    /** TODO-128 L1：内容库导入失败告警（FAILED 即触发，回灌 READY 即恢复）。 */
    @Scheduled(fixedDelayString = "${ops.alert.codestore-import.evaluate-interval-ms:60000}")
    public void evaluateCodestoreImport() {
        run(AlertRecord.RULE_CODESTORE_IMPORT_FAILED, properties.getCodestoreImport().isEnabled(),
                () -> stateMachine.submitBatch(AlertRecord.RULE_CODESTORE_IMPORT_FAILED,
                        codestoreImportFailedRule.collect()));
    }

    /**
     * 一次性信号过期（TODO-241 / OPS-03）：supply_gap_file_present 由审计编排直接写成触发中，
     * 没有规则负责恢复，此前会永远计入「触发中」。超过 oneShotTtlMinutes 仍未恢复的自动转为已恢复
     * （缺口仍在时编排会按小时重新触发一条，不会因此漏报）。
     */
    @Scheduled(fixedDelayString = "${ops.alert.one-shot-expire-interval-ms:300000}")
    public void expireOneShotSignals() {
        int ttlMinutes = properties.getOneShotTtlMinutes();
        if (!properties.isEnabled() || ttlMinutes <= 0) {
            return;
        }
        try {
            Instant cutoff = clock.instant().minus(Duration.ofMinutes(ttlMinutes));
            List<AlertRecord> stale = recordRepository.findByRuleKeyAndStatusAndFirstTriggeredAtBefore(
                    AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, cutoff);
            int expired = 0;
            for (AlertRecord record : stale) {
                expired += recordRepository.markResolvedIfStillFiring(record.getId(), clock.instant());
            }
            if (expired > 0) {
                log.info("alert one-shot signals expired rule={} count={}",
                        AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, expired);
            }
        } catch (Exception e) {
            log.warn("alert one-shot expire failed: {}", e.getMessage());
        }
    }

    @Scheduled(cron = "${ops.alert.cleanup-cron:0 40 3 * * *}")
    public void purgeOldRecords() {
        if (!properties.isEnabled()) {
            return;
        }
        try {
            Instant cutoff = clock.instant().minus(Duration.ofDays(Math.max(1, properties.getRetentionDays())));
            int purged = recordRepository.deleteResolvedBefore(cutoff);
            if (purged > 0) {
                log.info("alert record cleanup purged={} records", purged);
            }
        } catch (Exception e) {
            log.warn("alert record cleanup failed: {}", e.getMessage());
        }
    }

    private void run(String ruleKey, boolean ruleEnabled, Runnable evaluation) {
        if (!properties.isEnabled() || !ruleEnabled) {
            return;
        }
        try {
            evaluation.run();
        } catch (Exception e) {
            log.warn("alert rule {} evaluation failed: {}", ruleKey, e.getMessage());
        }
    }
}
